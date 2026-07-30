//go:build !windows

// sshsrv implements a built-in SSH server for pnet.
//
// The SSH server allows authenticated users to open interactive shell sessions
// or execute commands on the local node.  It is designed to be combined with
// the virtnet virtual-port feature: listen on "@ssh", expose as a resource of
// type "virt" with target "@ssh", and remote peers can reach it exclusively
// through the p2p tunnel without opening any real TCP port.
//
// Authentication:
//   - Public-key authentication via OpenSSH authorized_keys lines.
//   - Password authentication; passwords are stored as bcrypt hashes.
//
// Host key:
//   - If ssh_service.host_keys is empty the node's own NodeKeyFile is used,
//     giving a stable fingerprint tied to the node identity.
//   - Multiple host key files can be listed for algorithm diversity.
//
// Shell:
//   - Looks for bash first, falls back to /bin/sh.
//   - PTY (interactive) and non-PTY (command execution) modes are both
//     supported.  SSH agent forwarding is enabled.
//
// Port forwarding:
//   - Local and remote port forwarding are both permitted.

package service

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"pnet/config"

	"github.com/creack/pty"
	"github.com/gliderlabs/ssh"
	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"
	gossh "golang.org/x/crypto/ssh"
)

// sshService manages a running SSH server instance.
type sshService struct {
	srv    *ssh.Server
	cancel func()
}

// startSshService starts the SSH server described by cfg.
// nodeKeyFile is the pnet node's private key file and is used as the SSH
// host key when cfg.HostKeys is empty.
func startSshService(cfg config.SshServiceConfig, nodeKeyFile string) (*sshService, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	listen := cfg.Listen
	if listen == "" {
		listen = "127.0.0.1:2222"
	}

	// Build the SSH server options (authentication).
	var opts []ssh.Option

	// Collect all configured users.
	type sshUser struct {
		name    string
		pwdHash string
		pubkeys []ssh.PublicKey
	}
	var users []sshUser
	for _, ucfg := range cfg.Users {
		u := sshUser{name: ucfg.User, pwdHash: ucfg.Password}
		for _, line := range ucfg.AuthKeys {
			pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
			if err != nil {
				return nil, fmt.Errorf("ssh_service: parse auth_key for user %q: %w", ucfg.User, err)
			}
			u.pubkeys = append(u.pubkeys, pk)
		}
		users = append(users, u)
	}

	if len(users) > 0 {
		opts = append(opts, ssh.PasswordAuth(func(ctx ssh.Context, password string) bool {
			for _, u := range users {
				if ctx.User() != u.name || u.pwdHash == "" {
					continue
				}
				if bcrypt.CompareHashAndPassword([]byte(u.pwdHash), []byte(password)) == nil {
					return true
				}
			}
			log.Debugf("pnet ssh: password auth failed for user %q", ctx.User())
			return false
		}))
		opts = append(opts, ssh.PublicKeyAuth(func(ctx ssh.Context, key ssh.PublicKey) bool {
			for _, u := range users {
				if ctx.User() != u.name {
					continue
				}
				for _, pk := range u.pubkeys {
					if ssh.KeysEqual(pk, key) {
						return true
					}
				}
			}
			return false
		}))
	}

	// Resolve host key files.
	hostKeyFiles := cfg.HostKeys
	if len(hostKeyFiles) == 0 {
		if nodeKeyFile == "" {
			return nil, fmt.Errorf("ssh_service: no host_keys configured and nodeKeyFile is empty")
		}
		hostKeyFiles = []string{nodeKeyFile}
	}

	// Build the server.
	forwardHandler := &ssh.ForwardedTCPHandler{}
	shell := findShell()
	srv := &ssh.Server{
		Addr: listen,
		Handler: func(s ssh.Session) {
			handleSSHSession(s, shell)
		},
		ConnectionFailedCallback: func(_ net.Conn, err error) {
			log.Debugf("pnet ssh: connection failed: %v", err)
		},
		ReversePortForwardingCallback: func(_ ssh.Context, _ string, _ uint32) bool { return true },
		LocalPortForwardingCallback:   func(_ ssh.Context, _ string, _ uint32) bool { return true },
		RequestHandlers: map[string]ssh.RequestHandler{
			"tcpip-forward":        forwardHandler.HandleSSHRequest,
			"cancel-tcpip-forward": forwardHandler.HandleSSHRequest,
		},
		ChannelHandlers: ssh.DefaultChannelHandlers,
	}
	srv.ChannelHandlers["direct-tcpip"] = ssh.DirectTCPIPHandler

	for _, keyFile := range hostKeyFiles {
		keyPEM, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("ssh_service: read host key %q: %w", keyFile, err)
		}
		signer, err := gossh.ParsePrivateKey(keyPEM)
		if err != nil {
			return nil, fmt.Errorf("ssh_service: parse host key %q: %w", keyFile, err)
		}
		srv.HostSigners = append(srv.HostSigners, signer)
	}

	for _, opt := range opts {
		if err := srv.SetOption(opt); err != nil {
			return nil, fmt.Errorf("ssh_service: set option: %w", err)
		}
	}

	ln, err := NetListen(listen)
	if err != nil {
		return nil, fmt.Errorf("ssh_service: listen %s: %w", listen, err)
	}

	svc := &sshService{srv: srv}
	log.WithField("listen", listen).Info("pnet ssh service started")
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil {
			log.Debugf("pnet ssh serve stopped: %v", serveErr)
		}
	}()
	return svc, nil
}

func (s *sshService) close() {
	if s == nil {
		return
	}
	if s.cancel != nil {
		s.cancel()
	}
	if s.srv != nil {
		s.srv.Close()
		s.srv = nil
	}
}

// findShell returns the path to bash if available, otherwise /bin/sh.
func findShell() string {
	if path, err := exec.LookPath("bash"); err == nil {
		return path
	}
	return "/bin/sh"
}

// handleSSHSession handles an individual SSH session: PTY interactive or
// non-interactive command execution.
func handleSSHSession(s ssh.Session, shell string) {
	var cmd *exec.Cmd

	// SSH agent forwarding.
	agentEnv := ""
	if ssh.AgentRequested(s) {
		l, err := ssh.NewAgentListener()
		if err != nil {
			log.Warnf("pnet ssh: new agent listener: %v", err)
		} else {
			defer l.Close()
			go ssh.ForwardAgentConnections(l, s)
			agentEnv = fmt.Sprintf("SSH_AUTH_SOCK=%s", l.Addr().String())
		}
	}

	ptyReq, winCh, isPty := s.Pty()

	if isPty {
		cmd = exec.Command(shell)
		homeDir, _ := os.UserHomeDir()
		if homeDir != "" {
			cmd.Dir = homeDir
		}
		cmd.Env = append(os.Environ(), s.Environ()...)
		cmd.Env = append(cmd.Env, fmt.Sprintf("TERM=%s", ptyReq.Term))
		if agentEnv != "" {
			cmd.Env = append(cmd.Env, agentEnv)
		}
		// Login shell convention.
		cmd.Args[0] = "-" + cmd.Args[0][len(cmd.Args[0])-len(lastPathComponent(shell)):]

		f, err := pty.Start(cmd)
		if err != nil {
			log.Errorf("pnet ssh: pty start: %v", err)
			s.Exit(1) //nolint:errcheck
			return
		}
		defer f.Close()

		go func() {
			for win := range winCh {
				setWinsize(f, win.Width, win.Height)
			}
		}()
		go io.Copy(s, f) //nolint:errcheck
		go io.Copy(f, s) //nolint:errcheck
		cmd.Wait()       //nolint:errcheck

	} else {
		if s.RawCommand() == "" {
			cmd = exec.Command(shell)
			cmd.Stdin = s
		} else {
			cmd = exec.Command(shell, "-c", s.RawCommand())
			stdin, _ := cmd.StdinPipe()
			go func() {
				io.Copy(stdin, s) //nolint:errcheck
				stdin.Close()
			}()
		}
		cmd.Stdout = s
		cmd.Stderr = s.Stderr()
		cmd.Env = append(os.Environ(), s.Environ()...)
		if agentEnv != "" {
			cmd.Env = append(cmd.Env, agentEnv)
		}

		if err := cmd.Start(); err != nil {
			log.Errorf("pnet ssh: exec start: %v", err)
			s.Exit(1) //nolint:errcheck
			return
		}
		cmd.Wait() //nolint:errcheck
	}

	// Propagate the process exit code.
	exitErr, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if ok && !exitErr.Exited() {
		s.Exit(1) //nolint:errcheck
		return
	}
	if ok {
		s.Exit(exitErr.ExitStatus()) //nolint:errcheck
	}
}

func setWinsize(f *os.File, w, h int) {
	syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCSWINSZ),
		uintptr(unsafe.Pointer(&struct{ h, w, x, y uint16 }{uint16(h), uint16(w), 0, 0})))
}

// lastPathComponent returns the filename part of a path (e.g. "bash" from "/bin/bash").
func lastPathComponent(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[i+1:]
		}
	}
	return p
}
