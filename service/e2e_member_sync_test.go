//go:build e2e

package service

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pnet/config"
	"pnet/pki"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
)

func TestMemberSyncPropagatesConfigAcrossThreeNodes(t *testing.T) {
	root := projectRoot(t)
	echoAddr := startEchoServer(t)

	certDir := t.TempDir()
	caCert := filepath.Join(certDir, "ca.crt")
	caKey := filepath.Join(certDir, "ca.key")
	e2eGroup := []string{"pnet-e2e"}
	if _, err := pki.GenerateCA(caCert, caKey, "test-ca", e2eGroup, 7, -1); err != nil {
		t.Fatalf("generate ca: %v", err)
	}
	centerCert, centerKey := issueE2ENodeCert(t, certDir, "center", caCert, caKey, e2eGroup, []string{"config-admin"})
	bridgeCert, bridgeKey := issueE2ENodeCert(t, certDir, "bridge", caCert, caKey, e2eGroup, nil)
	targetCert, targetKey := issueE2ENodeCert(t, certDir, "target", caCert, caKey, e2eGroup, nil)

	configDir := t.TempDir()
	targetYML := fmt.Sprintf("ftun:\n  - listen: \"127.0.0.1:0\"\n    target: %q\n", echoAddr)
	if err := os.WriteFile(filepath.Join(configDir, "target.yml"), []byte(targetYML), 0o644); err != nil {
		t.Fatalf("write target.yml: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{caCert},
			NodeCertFile: centerCert,
			NodeKeyFile:  centerKey,
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/47101"},
			ConfigDir:    configDir,
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()

	bridgeCfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:    addrInfoToStrings(center.libp2pHost),
			CAFiles:      []string{caCert},
			NodeCertFile: bridgeCert,
			NodeKeyFile:  bridgeKey,
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/47102"},
		},
	}
	bridge := buildNodeHandle(t, bridgeCfg, root)
	defer bridge.close()

	targetCfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:      addrInfoToStrings(bridge.libp2pHost),
			ConfigSyncPeer: "center",
			CAFiles:        []string{caCert},
			NodeCertFile:   targetCert,
			NodeKeyFile:    targetKey,
			ListenAddrs:    []string{"/ip4/127.0.0.1/tcp/47103"},
		},
	}
	target := buildNodeHandle(t, targetCfg, root)
	defer target.close()

	pm := newProxyManager(ctx, target.runtime, "")
	target.runtime.proxyMgr = pm
	defer pm.Close()

	center.mustStart(t, ctx)
	_ = mustStartTestMemberSync(t, ctx, center)
	bridge.mustStart(t, ctx)
	_ = mustStartTestMemberSync(t, ctx, bridge)
	targetStart := time.Now()
	target.mustStart(t, ctx)
	_ = mustStartTestMemberSync(t, ctx, target)

	listenAddr := waitForFtunListener(t, pm, 10*time.Second)
	elapsed := time.Since(targetStart)
	t.Logf("member sync propagated config to target in %v via bridge; ftun=%s", elapsed, listenAddr)
	if elapsed > 10*time.Second {
		t.Fatalf("member sync convergence too slow: %v", elapsed)
	}

	if peers := center.libp2pHost.Network().Peers(); containsPeerID(peers, target.libp2pHost.ID()) {
		t.Fatalf("target unexpectedly connected directly to center; peers=%v", peers)
	}

	conn, err := net.DialTimeout("tcp", listenAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial target ftun listener: %v", err)
	}
	defer conn.Close()

	msg := []byte("member-sync-three-hop")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write through ftun: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read through ftun: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("echo mismatch: want %q got %q", msg, buf)
	}
	if got, ok := center.runtime.registry.get("target"); !ok || got.PeerID == "" {
		t.Fatalf("center did not learn target membership through bridge: %+v %v", got, ok)
	}
	if got, ok := bridge.runtime.registry.get("target"); !ok || got.PeerID == "" {
		t.Fatalf("bridge did not retain target membership: %+v %v", got, ok)
	}
	if got, ok := center.runtime.registry.get("bridge"); !ok || got.PeerID == "" {
		t.Fatalf("center did not retain bridge membership: %+v %v", got, ok)
	}
	if got := target.runtime.mergedCfg; got == nil || len(got.Ftun) != 1 {
		t.Fatalf("target merged config missing propagated ftun: %+v", got)
	}
}

func issueE2ENodeCert(t *testing.T, dir, peerName, caCert, caKey string, groups, roles []string) (string, string) {
	t.Helper()
	certFile := filepath.Join(dir, peerName+".crt")
	keyFile := filepath.Join(dir, peerName+".key")
	if _, err := pki.IssueNodeCert(keyFile, certFile, peerName, groups, caCert, caKey, 7, roles); err != nil {
		t.Fatalf("issue cert for %s: %v", peerName, err)
	}
	return certFile, keyFile
}

func waitForFtunListener(t *testing.T, pm *proxyManager, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		pm.mu.Lock()
		var listenAddr string
		if pm.ftun != nil && len(pm.ftun.listeners) > 0 {
			listenAddr = pm.ftun.listeners[0].Addr().String()
		}
		pm.mu.Unlock()
		if listenAddr != "" {
			return listenAddr
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("ftun listener not started within timeout")
	return ""
}

func containsPeerID(peers []libp2ppeer.ID, target libp2ppeer.ID) bool {
	for _, peerID := range peers {
		if peerID == target {
			return true
		}
	}
	return false
}

func mustStartTestMemberSync(t *testing.T, ctx context.Context, node *nodeHandle) *memberSyncManager {
	t.Helper()
	gm, err := newMemberSyncManager(ctx, node.runtime, node.runtime.cfg.P2P.NodeKeyFile, node.runtime.cfg.P2P.NodeCertFile)
	if err != nil {
		t.Fatalf("start member sync manager for %s: %v", node.runtime.identity.PeerName, err)
	}
	gm.start(ctx)
	return gm
}
