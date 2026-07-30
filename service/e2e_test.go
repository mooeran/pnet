//go:build e2e

package service

import (
	"context"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"pnet/config"
	"pnet/pki"

	libp2phost "github.com/libp2p/go-libp2p/core/host"
)

// projectRoot returns the standalone pnet module root.
func projectRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// file: .../pnet/service/e2e_test.go
	return filepath.Join(filepath.Dir(file), "..")
}

func runConnectCertE2E(t *testing.T, centerCfgName, node1CfgName string) {
	t.Helper()
	root := projectRoot(t)

	centerCfg, err := config.Load(filepath.Join(root, "test/pnet-e2e", centerCfgName))
	if err != nil {
		t.Fatalf("load center config: %v", err)
	}
	node1Cfg, err := config.Load(filepath.Join(root, "test/pnet-e2e", node1CfgName))
	if err != nil {
		t.Fatalf("load node1 config: %v", err)
	}
	configureE2ECerts(centerCfg, "center")
	configureE2ECerts(node1Cfg, "node1")
	if err := centerCfg.Validate(); err != nil {
		t.Fatalf("validate center config: %v", err)
	}
	if err := node1Cfg.Validate(); err != nil {
		t.Fatalf("validate node1 config: %v", err)
	}

	// --- Center ---
	centerVerify, err := pki.VerifyCertificate(pki.VerifyOptions{
		CertFile: centerCfg.P2P.NodeCertFile,
		KeyFile:  centerCfg.P2P.NodeKeyFile,
		CAFiles:  centerCfg.P2P.CAFiles,
	})
	if err != nil {
		t.Fatalf("verify center cert: %v", err)
	}
	centerKey, err := pki.Libp2pPrivateKeyFromFile(centerCfg.P2P.NodeKeyFile)
	if err != nil {
		t.Fatalf("center key: %v", err)
	}
	centerHost, centerVerifiedPeers, err := newHost(centerCfg, centerKey)
	if err != nil {
		t.Fatalf("create center host: %v", err)
	}
	defer centerHost.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	centerRuntime := newNodeRuntime(centerCfg, centerHost, centerVerify.Identity, centerVerifiedPeers)
	if err := centerRuntime.start(ctx); err != nil {
		t.Fatalf("start center: %v", err)
	}

	// Patch node1's boot_addrs to point at the actual center host.
	// The YAML may have an address-only boot_addr; here we inject the
	// authoritative multiaddr including the center's dynamic peerID.
	node1Cfg.P2P.BootAddrs = addrInfoToStrings(centerHost)

	// --- Node1 ---
	node1Verify, err := pki.VerifyCertificate(pki.VerifyOptions{
		CertFile: node1Cfg.P2P.NodeCertFile,
		KeyFile:  node1Cfg.P2P.NodeKeyFile,
		CAFiles:  node1Cfg.P2P.CAFiles,
	})
	if err != nil {
		t.Fatalf("verify node1 cert: %v", err)
	}
	node1Key, err := pki.Libp2pPrivateKeyFromFile(node1Cfg.P2P.NodeKeyFile)
	if err != nil {
		t.Fatalf("node1 key: %v", err)
	}
	node1Host, node1VerifiedPeers, err := newHost(node1Cfg, node1Key)
	if err != nil {
		t.Fatalf("create node1 host: %v", err)
	}
	defer node1Host.Close()

	node1Runtime := newNodeRuntime(node1Cfg, node1Host, node1Verify.Identity, node1VerifiedPeers)
	if err := node1Runtime.start(ctx); err != nil {
		t.Fatalf("node1 register with center: %v", err)
	}

	// Verify center registry converges to include node1 via member-sync.
	record := waitForRegistryRecord(t, centerRuntime.registry, "node1", 5*time.Second)
	if record.PeerName != "node1" {
		t.Errorf("registry peername: got %q, want %q", record.PeerName, "node1")
	}
	t.Logf("node1 registered: peerid=%s addrs=%v", record.PeerID, record.Addrs)
}

// expandCerts rewrites relative cert/key/ca paths to absolute.
func expandCerts(root string, cfg *config.Config) {
	cfg.P2P.NodeCertFile = absPath(root, cfg.P2P.NodeCertFile)
	cfg.P2P.NodeKeyFile = absPath(root, cfg.P2P.NodeKeyFile)
	for i, f := range cfg.P2P.CAFiles {
		cfg.P2P.CAFiles[i] = absPath(root, f)
	}
}

func absPath(root, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(root, p)
}

func TestConnectCertTCP(t *testing.T) {
	runConnectCertE2E(t, "center-connect-cert.yml", "node1-connect-cert.yml")
}

func TestConnectCertQUIC(t *testing.T) {
	runConnectCertE2E(t, "center-connect-cert-quic.yml", "node1-connect-cert-quic.yml")
}

func TestConnectCertWS(t *testing.T) {
	runConnectCertE2E(t, "center-connect-cert-ws.yml", "node1-connect-cert-ws.yml")
}

func TestConnectCertWSS(t *testing.T) {
	runConnectCertE2E(t, "center-connect-cert-wss.yml", "node1-connect-cert-wss.yml")
}

// TestConnectCertObfs verifies that two nodes can register with each other when
// obfs mode is enabled on both ends (ChaCha20-Poly1305 + flate + random padding).
func TestConnectCertObfs(t *testing.T) {
	root := projectRoot(t)

	centerCfg, err := config.Load(filepath.Join(root, "test/pnet-e2e", "center-connect-cert.yml"))
	if err != nil {
		t.Fatalf("load center config: %v", err)
	}
	node1Cfg, err := config.Load(filepath.Join(root, "test/pnet-e2e", "node1-connect-cert.yml"))
	if err != nil {
		t.Fatalf("load node1 config: %v", err)
	}
	configureE2ECerts(centerCfg, "center")
	configureE2ECerts(node1Cfg, "node1")

	// Enable obfs explicitly on both sides.
	centerObfs := true
	node1Obfs := true
	centerCfg.P2P.Obfs = &centerObfs
	node1Cfg.P2P.Obfs = &node1Obfs

	centerVerify, err := pki.VerifyCertificate(pki.VerifyOptions{
		CertFile: centerCfg.P2P.NodeCertFile,
		KeyFile:  centerCfg.P2P.NodeKeyFile,
		CAFiles:  centerCfg.P2P.CAFiles,
	})
	if err != nil {
		t.Fatalf("verify center cert: %v", err)
	}
	centerKey, err := pki.Libp2pPrivateKeyFromFile(centerCfg.P2P.NodeKeyFile)
	if err != nil {
		t.Fatalf("center key: %v", err)
	}
	centerHost, centerVerifiedPeers, err := newHost(centerCfg, centerKey)
	if err != nil {
		t.Fatalf("create center host: %v", err)
	}
	defer centerHost.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	centerRuntime := newNodeRuntime(centerCfg, centerHost, centerVerify.Identity, centerVerifiedPeers)
	if err := centerRuntime.start(ctx); err != nil {
		t.Fatalf("start center: %v", err)
	}

	node1Cfg.P2P.BootAddrs = addrInfoToStrings(centerHost)

	node1Verify, err := pki.VerifyCertificate(pki.VerifyOptions{
		CertFile: node1Cfg.P2P.NodeCertFile,
		KeyFile:  node1Cfg.P2P.NodeKeyFile,
		CAFiles:  node1Cfg.P2P.CAFiles,
	})
	if err != nil {
		t.Fatalf("verify node1 cert: %v", err)
	}
	node1Key, err := pki.Libp2pPrivateKeyFromFile(node1Cfg.P2P.NodeKeyFile)
	if err != nil {
		t.Fatalf("node1 key: %v", err)
	}
	node1Host, node1VerifiedPeers, err := newHost(node1Cfg, node1Key)
	if err != nil {
		t.Fatalf("create node1 host: %v", err)
	}
	defer node1Host.Close()

	node1Runtime := newNodeRuntime(node1Cfg, node1Host, node1Verify.Identity, node1VerifiedPeers)
	if err := node1Runtime.start(ctx); err != nil {
		t.Fatalf("node1 register with center (obfs): %v", err)
	}

	record := waitForRegistryRecord(t, centerRuntime.registry, "node1", 5*time.Second)
	if record.PeerName != "node1" {
		t.Errorf("registry peername: got %q, want %q", record.PeerName, "node1")
	}
	t.Logf("node1 registered (obfs): peerid=%s addrs=%v", record.PeerID, record.Addrs)
}

// addrInfoToStrings returns a list of full multiaddrs (including /p2p/<peerID>)
// for all listen addresses of host h.
func addrInfoToStrings(h libp2phost.Host) []string {
	out := make([]string, 0, len(h.Addrs()))
	for _, addr := range h.Addrs() {
		out = append(out, addr.String()+"/p2p/"+h.ID().String())
	}
	return out
}
