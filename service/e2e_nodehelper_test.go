//go:build e2e

package service

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"pnet/config"
	"pnet/pki"
	"pnet/relaysvc"
	"pnet/tunnel"

	libp2phost "github.com/libp2p/go-libp2p/core/host"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
)

// nodeHandle bundles everything needed to manage a test pnet node.
type nodeHandle struct {
	libp2pHost libp2phost.Host
	runtime    *nodeRuntime
	ctx        context.Context
	cancel     context.CancelFunc
}

func (h *nodeHandle) close() {
	h.cancel()
	_ = h.libp2pHost.Close()
}

// buildNodeHandle creates a pnet node (host + runtime) but does not start it.
// Call mustStart or startExpectError afterwards.
func buildNodeHandle(t *testing.T, cfg *config.Config, root string) *nodeHandle {
	t.Helper()
	expandCerts(root, cfg)
	for i, f := range cfg.P2P.Policy.CRLFiles {
		cfg.P2P.Policy.CRLFiles[i] = absPath(root, f)
	}
	verifyResult, err := pki.VerifyCertificate(pki.VerifyOptions{
		CertFile: cfg.P2P.NodeCertFile,
		KeyFile:  cfg.P2P.NodeKeyFile,
		CAFiles:  cfg.P2P.CAFiles,
	})
	if err != nil {
		t.Fatalf("verify cert for %s: %v", cfg.P2P.NodeCertFile, err)
	}
	peerName := verifyResult.Identity.PeerName
	key, err := pki.Libp2pPrivateKeyFromFile(cfg.P2P.NodeKeyFile)
	if err != nil {
		t.Fatalf("load key for %s: %v", peerName, err)
	}
	host, verifiedPeers, err := newHost(cfg, key)
	if err != nil {
		t.Fatalf("new host for %s: %v", peerName, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	rt := newNodeRuntime(cfg, host, verifyResult.Identity, verifiedPeers)
	return &nodeHandle{
		libp2pHost: host,
		runtime:    rt,
		ctx:        ctx,
		cancel:     cancel,
	}
}

// mustStart calls runtime.start and fails the test on error.
func (h *nodeHandle) mustStart(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := h.runtime.start(ctx); err != nil {
		h.cancel()
		_ = h.libp2pHost.Close()
		t.Fatalf("start node %s: %v", h.runtime.identity.PeerName, err)
	}
}

// startExpectError calls runtime.start and returns the error (may be nil).
func (h *nodeHandle) startExpectError(ctx context.Context) error {
	return h.runtime.start(ctx)
}

// mustStartRelay starts the relay service on this node. Fails the test if
// relay is not enabled in cfg or if starting fails.
func (h *nodeHandle) mustStartRelay(t *testing.T) {
	t.Helper()
	if _, err := relaysvc.Start(h.libp2pHost, h.runtime.cfg.P2P.RelayService); err != nil {
		t.Fatalf("start relay on %s: %v", h.runtime.identity.PeerName, err)
	}
}

// mustStartTunnel creates a tunnel service for h, exposing h's Resources.
func (h *nodeHandle) mustStartTunnel(t *testing.T) *tunnel.Service {
	t.Helper()
	if len(h.runtime.cfg.Resources) == 0 {
		t.Fatal("mustStartTunnel: no resources configured")
	}
	vp := h.runtime.verifiedPeers
	return tunnel.New(h.libp2pHost, h.runtime.cfg.Resources, func(id libp2ppeer.ID) (pki.Identity, bool) {
		if vp != nil {
			return vp.VerifiedIdentity(id)
		}
		return pki.Identity{}, false
	})
}

// startEchoServer launches an in-process TCP echo server and returns its addr.
// It is registered for cleanup with t.Cleanup.
func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo server listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().String()
}

// writeTempFile writes content to a temp file in dir and returns its path.
// It is registered for cleanup with t.Cleanup.
func writeTempFile(t *testing.T, dir, pattern string, content []byte) string {
	t.Helper()
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	path := f.Name()
	t.Cleanup(func() { os.Remove(path) })
	if _, err := f.Write(content); err != nil {
		f.Close()
		t.Fatalf("write temp file: %v", err)
	}
	f.Close()
	return path
}

func waitForRegistryRecord(t *testing.T, registry *centerRegistry, peerName string, timeout time.Duration) registryRecord {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if record, ok := registry.get(peerName); ok {
			return record
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("registry record for %s not visible within %v", peerName, timeout)
	return registryRecord{}
}
