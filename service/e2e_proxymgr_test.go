//go:build e2e

package service

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pnet/config"
	"pnet/configmerge"
)

// TestProxyManagerLateAttachReplaysMergedConfig verifies the startup race fix:
// if remote config lands before proxyMgr is attached, bringing up proxyMgr with
// runtime.mergedCfg must still start the pushed services.
func TestProxyManagerLateAttachReplaysMergedConfig(t *testing.T) {
	echoAddr := startEchoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	baseCfg := &config.Config{}
	runtime := &nodeRuntime{
		cfg:                   baseCfg,
		mergedCfg:             baseCfg,
		relayRefreshCh:        make(chan struct{}, 1),
		lastAppliedConfigHash: configHash(baseCfg),
	}

	supplement := &config.Config{
		Ftun: []config.FtunConfig{{Listen: "127.0.0.1:0", Target: echoAddr}},
	}
	runtime.applyMergedConfig(ctx, configmerge.Merge(baseCfg, supplement), "member-sync:center")

	pm := newProxyManager(ctx, runtime, "")
	runtime.proxyMgr = pm
	defer pm.Close()

	if err := pm.Update(runtime.mergedCfg); err != nil {
		t.Fatalf("proxyMgr.Update(mergedCfg): %v", err)
	}

	pm.mu.Lock()
	ftunSvc := pm.ftun
	pm.mu.Unlock()
	if ftunSvc == nil || len(ftunSvc.listeners) == 0 {
		t.Fatal("late-attached proxyMgr did not start ftun from merged config")
	}

	listenAddr := ftunSvc.listeners[0].Addr().String()
	conn, err := net.DialTimeout("tcp", listenAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial late-attached ftun listener: %v", err)
	}
	defer conn.Close()

	msg := []byte("late-attach-merged-config")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("echo mismatch: want %q got %q", msg, buf)
	}
}

// ── proxyManager unit-level tests ────────────────────────────────────────────

// TestProxyManagerUpdateStartsFtun verifies that proxyManager.Update creates
// direct-TCP ftun listeners and that traffic is actually forwarded.
func TestProxyManagerUpdateStartsFtun(t *testing.T) {
	echoAddr := startEchoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pm := newProxyManager(ctx, nil, "") // nil runtime: direct-TCP targets only
	defer pm.Close()

	if err := pm.Update(&config.Config{
		Ftun: []config.FtunConfig{{Listen: "127.0.0.1:0", Target: echoAddr}},
	}); err != nil {
		t.Fatalf("proxyManager.Update: %v", err)
	}

	pm.mu.Lock()
	ftunSvc := pm.ftun
	pm.mu.Unlock()

	if ftunSvc == nil || len(ftunSvc.listeners) == 0 {
		t.Fatal("no ftun listeners started after Update")
	}
	listenAddr := ftunSvc.listeners[0].Addr().String()

	conn, err := net.DialTimeout("tcp", listenAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial ftun listener: %v", err)
	}
	defer conn.Close()

	msg := []byte("proxymgr-ftun-ok")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: want %q got %q", msg, buf)
	}
}

// TestProxyManagerReload verifies that calling Update a second time stops the
// old listeners and starts new ones.  After a reload with an empty config the
// old listen address must no longer accept connections.
func TestProxyManagerReload(t *testing.T) {
	echoAddr := startEchoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pm := newProxyManager(ctx, nil, "")
	defer pm.Close()

	// First Update: start one ftun listener.
	if err := pm.Update(&config.Config{
		Ftun: []config.FtunConfig{{Listen: "127.0.0.1:0", Target: echoAddr}},
	}); err != nil {
		t.Fatalf("first Update: %v", err)
	}

	pm.mu.Lock()
	firstAddr := pm.ftun.listeners[0].Addr().String()
	pm.mu.Unlock()

	// Sanity-check: first listener is reachable.
	c, err := net.DialTimeout("tcp", firstAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("first listener not reachable: %v", err)
	}
	c.Close()

	// Second Update: empty config → no ftun.
	if err := pm.Update(&config.Config{}); err != nil {
		t.Fatalf("second Update: %v", err)
	}

	pm.mu.Lock()
	ftunAfterReload := pm.ftun
	pm.mu.Unlock()

	if ftunAfterReload != nil {
		t.Error("pm.ftun should be nil after reload with empty config")
	}

	// Old listener must be closed: new connections should be refused.
	c2, err := net.DialTimeout("tcp", firstAddr, 400*time.Millisecond)
	if err == nil {
		c2.Close()
		t.Error("expected connection refused to old listener after reload, but connected")
	}
}

// TestProxyManagerSocksStartStop verifies that socks5 is started/stopped
// through proxyManager.Update.
func TestProxyManagerSocksStartStop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pm := newProxyManager(ctx, nil, "")
	defer pm.Close()

	// Update with socks5 enabled.
	if err := pm.Update(&config.Config{
		Socks5: config.SocksProxyConfig{Enabled: true, Listen: "127.0.0.1:0"},
	}); err != nil {
		t.Fatalf("Update socks5: %v", err)
	}

	pm.mu.Lock()
	socksSvc := pm.socks
	pm.mu.Unlock()

	if socksSvc == nil {
		t.Fatal("socks5 service not started after Update")
	}
	socksAddr := socksSvc[0].ln.Addr().String()

	// TCP-level connectivity: we just check the port is accepting.
	c, err := net.DialTimeout("tcp", socksAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("socks5 listener not reachable: %v", err)
	}
	c.Close()

	// Reload with socks5 disabled.
	if err := pm.Update(&config.Config{}); err != nil {
		t.Fatalf("Update empty: %v", err)
	}

	pm.mu.Lock()
	socksAfter := pm.socks
	pm.mu.Unlock()

	if socksAfter != nil {
		t.Error("pm.socks should be nil after reload with disabled socks5")
	}

	// Old socks5 port must no longer be accepting.
	c2, err := net.DialTimeout("tcp", socksAddr, 400*time.Millisecond)
	if err == nil {
		c2.Close()
		t.Error("expected socks5 listener closed after reload, but connected")
	}
}

// ── end-to-end: center pushes proxy config to node ───────────────────────────

// TestCenterPushesProxyConfigToNode verifies the member-sync config delivery flow:
//
//  1. Center's config_dir contains node1.yml with an ftun entry.
//  2. Node1 starts with NO local ftun config but has a proxyMgr wired up.
//  3. Center builds the supplement for node1 and applies it (simulating what
//     memberSyncManager.processRegistryRecord does in production when it detects
//     a newly-seen peer).
//  4. We verify echo traffic flows through the applied ftun entry.
func TestCenterPushesProxyConfigToNode(t *testing.T) {
	root := projectRoot(t)
	echoAddr := startEchoServer(t)

	// Write per-node config file: only ftun section needed.
	configDir := t.TempDir()
	node1YML := fmt.Sprintf("ftun:\n  - listen: \"127.0.0.1:0\"\n    target: %q\n", echoAddr)
	if err := os.WriteFile(filepath.Join(configDir, "node1.yml"), []byte(node1YML), 0o644); err != nil {
		t.Fatalf("write node1.yml: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// ── Center with config_dir ──────────────────────────────────────────────
	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("center.crt"),
			NodeKeyFile:  e2eCertPath("center.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
			ConfigDir:    configDir,
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()
	center.mustStart(t, ctx)

	// ── Node1: no ftun in local config ─────────────────────────────────────
	node1Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:      addrInfoToStrings(center.libp2pHost),
			ConfigSyncPeer: "center",
			CAFiles:        []string{e2eCertPath("ca.crt")},
			NodeCertFile:   e2eCertPath("node1.crt"),
			NodeKeyFile:    e2eCertPath("node1.key"),
			ListenAddrs:    []string{"/ip4/127.0.0.1/tcp/0"},
		},
	}
	node1 := buildNodeHandle(t, node1Cfg, root)
	defer node1.close()

	// Wire proxyMgr so config apply can reload proxy services.
	pm := newProxyManager(ctx, node1.runtime, "")
	node1.runtime.proxyMgr = pm
	defer pm.Close()

	node1.mustStart(t, ctx)

	// Simulate member-sync config delivery: center builds supplement for node1 and
	// node1 applies the merged config (in production this is triggered by
	// memberSyncManager.processRegistryRecord detecting node1 as a new peer).
	supplement, err := center.runtime.buildConfigSupplement("node1")
	if err != nil {
		t.Fatalf("buildConfigSupplement: %v", err)
	}
	node1.runtime.applyMergedConfig(ctx, configmerge.Merge(node1.runtime.cfg, supplement), "member-sync:center")

	// ── Verify ftun listener is running ────────────────────────────────────
	var listenAddr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pm.mu.Lock()
		if pm.ftun != nil && len(pm.ftun.listeners) > 0 {
			listenAddr = pm.ftun.listeners[0].Addr().String()
		}
		pm.mu.Unlock()
		if listenAddr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if listenAddr == "" {
		t.Fatal("ftun listener not started after config delivery")
	}
	t.Logf("ftun listener started at %s", listenAddr)

	// ── Verify echo traffic through the pushed ftun ─────────────────────────
	conn, err := net.DialTimeout("tcp", listenAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial pushed ftun listener: %v", err)
	}
	defer conn.Close()

	msg := []byte("center-push-ftun-test")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: want %q got %q", msg, buf)
	}
	t.Logf("center-pushed ftun echo OK: %q", buf)
}

// TestCenterPushSocks5ThenReload verifies that the center can push socks5
// config, the node starts it, and a second push (with socks5 absent) stops it.
func TestCenterPushSocks5ThenReload(t *testing.T) {
	root := projectRoot(t)

	configDir := t.TempDir()
	// First version: socks5 enabled.
	socks5YML := "socks5:\n  enabled: true\n  listen: \"127.0.0.1:0\"\n"
	node1YMLPath := filepath.Join(configDir, "node1.yml")
	if err := os.WriteFile(node1YMLPath, []byte(socks5YML), 0o644); err != nil {
		t.Fatalf("write node1.yml: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("center.crt"),
			NodeKeyFile:  e2eCertPath("center.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
			ConfigDir:    configDir,
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()
	center.mustStart(t, ctx)

	node1Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:      addrInfoToStrings(center.libp2pHost),
			ConfigSyncPeer: "center",
			CAFiles:        []string{e2eCertPath("ca.crt")},
			NodeCertFile:   e2eCertPath("node1.crt"),
			NodeKeyFile:    e2eCertPath("node1.key"),
			ListenAddrs:    []string{"/ip4/127.0.0.1/tcp/0"},
		},
	}
	node1 := buildNodeHandle(t, node1Cfg, root)
	defer node1.close()

	pm := newProxyManager(ctx, node1.runtime, "")
	node1.runtime.proxyMgr = pm
	defer pm.Close()

	node1.mustStart(t, ctx)

	// Deliver initial socks5 config via simulated member-sync push.
	supplement, err := center.runtime.buildConfigSupplement("node1")
	if err != nil {
		t.Fatalf("buildConfigSupplement: %v", err)
	}
	node1.runtime.applyMergedConfig(ctx, configmerge.Merge(node1.runtime.cfg, supplement), "member-sync:center")

	// Verify socks5 started.
	var socksAddr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pm.mu.Lock()
		if len(pm.socks) > 0 {
			socksAddr = pm.socks[0].ln.Addr().String()
		}
		pm.mu.Unlock()
		if socksAddr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if socksAddr == "" {
		t.Fatal("socks5 listener not started after config delivery")
	}
	t.Logf("socks5 listener started at %s", socksAddr)

	// Verify the socks5 port is reachable at TCP level.
	c, err := net.DialTimeout("tcp", socksAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("socks5 listener not reachable: %v", err)
	}
	c.Close()

	// Overwrite node1.yml (empty: no socks5) and simulate a second member-sync push.
	if err := os.WriteFile(node1YMLPath, []byte("{}\n"), 0o644); err != nil {
		t.Fatalf("overwrite node1.yml: %v", err)
	}

	// Simulate member-sync config push after file update.
	supplement2, err := center.runtime.buildConfigSupplement("node1")
	if err != nil {
		t.Fatalf("buildConfigSupplement: %v", err)
	}
	node1.runtime.applyMergedConfig(ctx, configmerge.Merge(node1.runtime.cfg, supplement2), "member-sync:center")

	pm.mu.Lock()
	socksAfter := pm.socks
	pm.mu.Unlock()

	if socksAfter != nil {
		t.Error("pm.socks should be nil after center removed socks5 config")
	}
	t.Log("socks5 correctly stopped after config update")
}

func TestCenterPushHttpTunThenReload(t *testing.T) {
	root := projectRoot(t)
	echoAddr := startEchoServer(t)

	configDir := t.TempDir()
	node1YMLPath := filepath.Join(configDir, "node1.yml")
	httptunYML := fmt.Sprintf("httptun:\n  enabled: true\n  server:\n    enabled: true\n    listen: \"127.0.0.1:0\"\n    tunnel_path: \"/_tunnel/node1\"\n    allow_targets:\n      - %q\n", echoAddr)
	if err := os.WriteFile(node1YMLPath, []byte(httptunYML), 0o644); err != nil {
		t.Fatalf("write node1.yml: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("center.crt"),
			NodeKeyFile:  e2eCertPath("center.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
			ConfigDir:    configDir,
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()
	center.mustStart(t, ctx)

	node1Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:      addrInfoToStrings(center.libp2pHost),
			ConfigSyncPeer: "center",
			CAFiles:        []string{e2eCertPath("ca.crt")},
			NodeCertFile:   e2eCertPath("node1.crt"),
			NodeKeyFile:    e2eCertPath("node1.key"),
			ListenAddrs:    []string{"/ip4/127.0.0.1/tcp/0"},
		},
	}
	node1 := buildNodeHandle(t, node1Cfg, root)
	defer node1.close()

	pm := newProxyManager(ctx, node1.runtime, "")
	node1.runtime.proxyMgr = pm
	defer pm.Close()

	node1.mustStart(t, ctx)

	// First delivery: start httptun server.
	supplement, err := center.runtime.buildConfigSupplement("node1")
	if err != nil {
		t.Fatalf("buildConfigSupplement: %v", err)
	}
	node1.runtime.applyMergedConfig(ctx, configmerge.Merge(node1.runtime.cfg, supplement), "member-sync:center")

	var serverAddr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pm.mu.Lock()
		if pm.httptun != nil && pm.httptun.serverListener != nil {
			serverAddr = pm.httptun.serverListener.Addr().String()
		}
		pm.mu.Unlock()
		if serverAddr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if serverAddr == "" {
		t.Fatal("httptun server not started after config delivery")
	}

	resp, err := http.Get("http://" + serverAddr + "/")
	if err != nil {
		t.Fatalf("httptun server not reachable: %v", err)
	}
	_ = resp.Body.Close()

	// Second delivery: remove httptun config and ensure service is stopped.
	if err := os.WriteFile(node1YMLPath, []byte("{}\n"), 0o644); err != nil {
		t.Fatalf("overwrite node1.yml: %v", err)
	}
	supplement2, err := center.runtime.buildConfigSupplement("node1")
	if err != nil {
		t.Fatalf("buildConfigSupplement: %v", err)
	}
	node1.runtime.applyMergedConfig(ctx, configmerge.Merge(node1.runtime.cfg, supplement2), "member-sync:center")

	pm.mu.Lock()
	httptunAfter := pm.httptun
	pm.mu.Unlock()
	if httptunAfter != nil {
		t.Fatal("pm.httptun should be nil after center removed httptun config")
	}

	c, err := net.DialTimeout("tcp", serverAddr, 400*time.Millisecond)
	if err == nil {
		_ = c.Close()
		t.Fatal("expected httptun listener closed after reload, but connected")
	}
}

// TestConfigAdminAppliesOwnConfigDirChanges verifies that a config-admin node
// hot-reloads its own <peername>.yml changes from ConfigDir instead of only
// publishing them to other peers.
func TestConfigAdminAppliesOwnConfigDirChanges(t *testing.T) {
	root := projectRoot(t)
	echoAddr := startEchoServer(t)

	configDir := t.TempDir()
	centerYMLPath := filepath.Join(configDir, "center.yml")
	centerYML := fmt.Sprintf("ftun:\n  - listen: \"127.0.0.1:0\"\n    target: %q\n", echoAddr)
	if err := os.WriteFile(centerYMLPath, []byte(centerYML), 0o644); err != nil {
		t.Fatalf("write center.yml: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("center.crt"),
			NodeKeyFile:  e2eCertPath("center.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
			ConfigDir:    configDir,
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()

	pm := newProxyManager(ctx, center.runtime, "")
	center.runtime.proxyMgr = pm
	defer pm.Close()

	center.mustStart(t, ctx)
	gm := mustStartTestMemberSync(t, ctx, center)

	if err := gm.publishChangedConfigs(ctx); err != nil {
		t.Fatalf("publishChangedConfigs: %v", err)
	}

	var listenAddr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pm.mu.Lock()
		if pm.ftun != nil && len(pm.ftun.listeners) > 0 {
			listenAddr = pm.ftun.listeners[0].Addr().String()
		}
		pm.mu.Unlock()
		if listenAddr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if listenAddr == "" {
		t.Fatal("config-admin did not hot-reload its own ftun config")
	}

	conn, err := net.DialTimeout("tcp", listenAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial self-applied ftun listener: %v", err)
	}
	defer conn.Close()

	msg := []byte("center-self-config-reload")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("echo mismatch: want %q got %q", msg, buf)
	}
}
