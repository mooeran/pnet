//go:build windows

// sshsrv_windows provides a limited SSH server for pnet on Windows.
//
// Windows does not support the creack/pty library, so PTY (interactive shell)
// mode is unavailable.  Non-PTY command execution via cmd.exe works normally.
// When a client requests a PTY session the server runs cmd.exe without a
// pseudo-terminal; interactive programs that require a proper terminal (e.g.
// vim, top) will not function, but command-line tools work fine.

package service

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"

	"pnet/config"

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
func startSshService(cfg config.SshServiceConfig, nodeKeyFile string) (*sshService, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	listen := cfg.Listen
	if listen == "" {
		listen = "127.0.0.1:2222"
	}

	var opts []ssh.Option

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

	hostKeyFiles := cfg.HostKeys
	if len(hostKeyFiles) == 0 {
		if nodeKeyFile == "" {
			return nil, fmt.Errorf("ssh_service: no host_keys configured and nodeKeyFile is empty")
		}
		hostKeyFiles = []string{nodeKeyFile}
	}

	forwardHandler := &ssh.ForwardedTCPHandler{}
	srv := &ssh.Server{
		Addr:    listen,
		Handler: handleSSHSession,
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
	log.WithField("listen", listen).Info("pnet ssh service started (Windows, no PTY)")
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

// handleSSHSession handles SSH sessions on Windows without PTY.
// Uses cmd.exe for all session types (interactive and command).
func handleSSHSession(s ssh.Session) {
	shell := "cmd.exe"

	var cmd *exec.Cmd
	if s.RawCommand() == "" {
		cmd = exec.Command(shell)
		cmd.Stdin = s
	} else {
		cmd = exec.Command(shell, "/c", s.RawCommand())
		stdin, _ := cmd.StdinPipe()
		go func() {
			io.Copy(stdin, s) //nolint:errcheck
			stdin.Close()
		}()
	}
	cmd.Stdout = s
	cmd.Stderr = s.Stderr()
	cmd.Env = append(os.Environ(), s.Environ()...)

	if err := cmd.Start(); err != nil {
		log.Errorf("pnet ssh: exec start: %v", err)
		s.Exit(1) //nolint:errcheck
		return
	}
	if err := cmd.Wait(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			s.Exit(exitErr.ExitCode()) //nolint:errcheck
			return
		}
	}
}
