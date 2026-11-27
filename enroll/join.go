package enroll

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"pnet/config"
	"pnet/pki"

	"gopkg.in/yaml.v3"
)

const (
	joinPollWait        = 30 * time.Second
	joinRetryBackoff    = 5 * time.Second
	joinMaxRetryBackoff = time.Minute
)

type JoinOptions struct {
	Token    Token
	Dir      string
	PeerName string
	Hostname string
	// ForceConfig overwrites an existing pnet.yml.
	ForceConfig bool
	Out         io.Writer
}

type JoinResult struct {
	PeerName      string
	PeerID        string
	ConfigPath    string
	ConfigWritten bool
}

// Join enrolls this machine: it creates (or reuses) the node key in Dir,
// submits a CSR, waits for approval and installs the returned bundle.
func Join(ctx context.Context, opts JoinOptions) (*JoinResult, error) {
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	dir, err := filepath.Abs(opts.Dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", dir, err)
	}
	keyFile := filepath.Join(dir, "node.key")
	var peerID string
	if _, err := os.Stat(keyFile); err == nil {
		if peerID, err = pki.PeerIDFromPrivateKeyFile(keyFile); err != nil {
			return nil, err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if peerID, err = pki.GenerateNodeKey(keyFile); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	csrPEM, err := pki.CreateCSR(keyFile, opts.PeerName, nil, peerID, nil)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "peername:          %s\npeerid:            %s\nverification code: %s\n", opts.PeerName, peerID, VerificationCode(peerID))

	client := NewJoinClient(opts.Token)
	resp, err := client.Enroll(ctx, EnrollRequest{
		CSRPEM:   string(csrPEM),
		Hostname: opts.Hostname,
		OS:       runtime.GOOS,
		AuthKey:  opts.Token.AuthKey,
	})
	if err != nil {
		return nil, err
	}
	if resp.Status == StatusPending {
		fmt.Fprintf(out, "waiting for approval; on the server run:\n  pnet enroll approve --group <group> %s\n", resp.Code)
		resp, err = waitApproval(ctx, client, resp.ID, resp.PollToken)
		if err != nil {
			return nil, err
		}
	}
	switch resp.Status {
	case StatusApproved:
	case StatusRejected:
		return nil, fmt.Errorf("enroll request rejected: %s", resp.Message)
	default:
		return nil, fmt.Errorf("unexpected enroll status %q", resp.Status)
	}
	if resp.Bundle == nil {
		return nil, fmt.Errorf("approved response has no bundle")
	}
	result, err := install(dir, keyFile, peerID, opts, resp.Bundle)
	if err != nil {
		return nil, err
	}
	return result, nil
}

func waitApproval(ctx context.Context, client *Client, id, pollToken string) (*EnrollResponse, error) {
	backoff := joinRetryBackoff
	for {
		resp, err := client.Poll(ctx, id, pollToken, joinPollWait)
		if err == nil {
			if resp.Status != StatusPending {
				return resp, nil
			}
			backoff = joinRetryBackoff
			continue
		}
		var httpErr *HTTPError
		if errors.As(err, &httpErr) && httpErr.Status == 404 {
			return nil, fmt.Errorf("enroll request expired or was replaced; run join again")
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > joinMaxRetryBackoff {
			backoff = joinMaxRetryBackoff
		}
	}
}

func install(dir, keyFile, peerID string, opts JoinOptions, b *Bundle) (*JoinResult, error) {
	if _, err := VerifyBundle(b, peerID, opts.Token.CAFingerprint); err != nil {
		return nil, err
	}
	certFile := filepath.Join(dir, "node.crt")
	caFiles := make([]string, 0, len(b.CAFiles))
	for i, data := range b.CAFiles {
		name := "ca.crt"
		if len(b.CAFiles) > 1 {
			name = fmt.Sprintf("ca-%d.crt", i+1)
		}
		path := filepath.Join(dir, name)
		// Byte-identical CA files keep the CA-derived obfs key in sync.
		if err := WriteFileAtomic(path, []byte(data), 0o644); err != nil {
			return nil, err
		}
		caFiles = append(caFiles, path)
	}
	if err := WriteFileAtomic(certFile, []byte(b.CertPEM), 0o600); err != nil {
		return nil, err
	}
	crlDir := filepath.Join(dir, "crl-cache")
	for _, blob := range b.CRLs {
		data := []byte(blob.CRLPEM + blob.IssuerChainPEM)
		crlDER, _, err := pki.DecodeCRLBundle(data)
		if err != nil {
			return nil, err
		}
		name, err := pki.CRLCacheFileName(crlDER)
		if err != nil {
			return nil, err
		}
		// The daemon re-verifies cached CRLs on load.
		if err := WriteFileAtomic(filepath.Join(crlDir, name), data, 0o644); err != nil {
			return nil, err
		}
	}

	result := &JoinResult{PeerName: b.PeerName, PeerID: peerID, ConfigPath: filepath.Join(dir, "pnet.yml")}
	if _, err := os.Stat(result.ConfigPath); err == nil && !opts.ForceConfig {
		return result, nil
	}
	var cfg config.Config
	if b.ConfigYAML != "" {
		if err := yaml.Unmarshal([]byte(b.ConfigYAML), &cfg); err != nil {
			return nil, fmt.Errorf("parse bootstrap config: %w", err)
		}
	}
	cfg.P2P.CAFiles = caFiles
	cfg.P2P.NodeCertFile = certFile
	cfg.P2P.NodeKeyFile = keyFile
	cfg.Enroll = config.EnrollConfig{Server: opts.Token.Server, ServerPeerName: b.ServerPeerName, TLS: opts.Token.TLS}
	data, err := yaml.Marshal(&cfg)
	if err != nil {
		return nil, fmt.Errorf("encode config: %w", err)
	}
	if err := WriteFileAtomic(result.ConfigPath, data, 0o600); err != nil {
		return nil, err
	}
	result.ConfigWritten = true
	return result, nil
}
