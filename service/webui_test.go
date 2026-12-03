package service

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pnet/config"
	"pnet/enroll"
	"pnet/pki"
	"pnet/webui"
)

func TestServiceWebUIVirtualListenerAndBackend(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "node-configs")
	if err := os.MkdirAll(filepath.Join(cfgDir, "_groups"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "web-01.yml"), []byte("socks5:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctrlPath := filepath.Join(dir, "center.yml")
	ctrlYAML := `p2p:
  ca_files: [/etc/pnet/ca.crt]
  node_cert_file: /etc/pnet/center.crt
  node_key_file: /etc/pnet/center.key
  obfs_key: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
  config_dir: ` + cfgDir + `
web_ui:
  enabled: true
  listen: "@webui-test"
  token: "service-webui-test-token-123456"
`
	if err := os.WriteFile(ctrlPath, []byte(ctrlYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(ctrlPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Use an isolated virtual service manager so parallel/other tests aren't disturbed.
	prevVSMgr := VSMgr
	VSMgr = NewVirtSrvMgr(ctx)
	t.Cleanup(func() { VSMgr = prevVSMgr })

	rt := newNodeRuntime(cfg, nil, pki.Identity{
		PeerName: "center",
		PeerID:   "12D3KooWCenterTest",
		Groups:   []string{"ops"},
		Roles:    []string{"config-admin"},
		Serial:   "100",
		NotAfter: time.Now().Add(30 * 24 * time.Hour),
	}, nil)
	rt.registry.upsert(registryRecord{
		PeerName:  "web-01",
		PeerID:    "12D3KooWWeb01Test",
		Groups:    []string{"ops"},
		Addrs:     []string{"/ip4/198.51.100.10/tcp/4101"},
		ExpiresAt: time.Now().Add(10 * time.Minute),
	})

	srv, err := startWebUIServer(ctx, rt, nil, ctrlPath)
	if err != nil {
		t.Fatalf("startWebUIServer: %v", err)
	}
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutdownCancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				return netVirtDial(dialCtx, "@webui-test")
			},
		},
	}

	// Unauthenticated request over @webui-test -> 401
	resp, err := client.Get("http://webui.local/api/v1/overview")
	if err != nil {
		t.Fatalf("GET overview unauthed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthed overview status=%d, want 401", resp.StatusCode)
	}

	// Bearer-authenticated overview
	req, _ := http.NewRequest(http.MethodGet, "http://webui.local/api/v1/overview", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.WebUI.Token)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET overview authed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authed overview status=%d", resp.StatusCode)
	}
	var ov webui.OverviewResponse
	if err := json.NewDecoder(resp.Body).Decode(&ov); err != nil {
		t.Fatal(err)
	}
	if ov.PeerName != "center" || !ov.Capabilities.HasConfigAdmin || !ov.Capabilities.HasConfigDir || ov.Capabilities.HasEnroll {
		t.Fatalf("unexpected overview: %+v", ov)
	}

	// Verify nodes list merges local node, registry peer, and has_config
	req, _ = http.NewRequest(http.MethodGet, "http://webui.local/api/v1/nodes", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.WebUI.Token)
	respNodes, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET nodes: %v", err)
	}
	defer respNodes.Body.Close()
	if respNodes.StatusCode != http.StatusOK {
		t.Fatalf("GET nodes status=%d", respNodes.StatusCode)
	}
	var nodesResp webui.NodesResponse
	if err := json.NewDecoder(respNodes.Body).Decode(&nodesResp); err != nil {
		t.Fatal(err)
	}
	if len(nodesResp.Nodes) != 2 || !nodesResp.Nodes[0].IsLocal || nodesResp.Nodes[0].Version == "" || nodesResp.Nodes[1].PeerName != "web-01" || !nodesResp.Nodes[1].HasConfig {
		t.Fatalf("unexpected nodes response: %+v", nodesResp.Nodes)
	}

	// Verify control config redaction through HTTP endpoint
	req, _ = http.NewRequest(http.MethodGet, "http://webui.local/api/v1/configs/control/center.yml", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.WebUI.Token)
	resp2, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET control config: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("control config status=%d", resp2.StatusCode)
	}
	var fileResp webui.ConfigFileResponse
	if err := json.NewDecoder(resp2.Body).Decode(&fileResp); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fileResp.Content, cfg.WebUI.Token) || strings.Contains(fileResp.Content, "0123456789abcdef") {
		t.Fatalf("control config leaked secrets:\n%s", fileResp.Content)
	}

	// Verify enroll state degrades cleanly when enrollSrv is nil
	req, _ = http.NewRequest(http.MethodGet, "http://webui.local/api/v1/enroll/state", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.WebUI.Token)
	resp3, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET enroll state: %v", err)
	}
	defer resp3.Body.Close()
	var enrollState webui.EnrollStateResponse
	if err := json.NewDecoder(resp3.Body).Decode(&enrollState); err != nil {
		t.Fatal(err)
	}
	if enrollState.Enabled {
		t.Fatalf("expected enroll disabled, got %+v", enrollState)
	}
}

func TestServiceWebUIOnNodeChangedUsesDaemonContext(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "node-configs")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctrlPath := filepath.Join(dir, "center.yml")
	ctrlYAML := `p2p:
  ca_files: [/etc/pnet/ca.crt]
  node_cert_file: /etc/pnet/center.crt
  node_key_file: /etc/pnet/center.key
  config_dir: ` + cfgDir + `
web_ui:
  enabled: true
  listen: "127.0.0.1:0"
  token: "daemon-ctx-test-token-1234567890"
`
	if err := os.WriteFile(ctrlPath, []byte(ctrlYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(ctrlPath)
	if err != nil {
		t.Fatal(err)
	}

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()

	rt := newNodeRuntime(cfg, nil, pki.Identity{
		PeerName: "center",
		PeerID:   "12D3KooWCenterCtx",
		Groups:   []string{"ops"},
		Roles:    []string{"config-admin"},
	}, nil)

	capturedCtxCh := make(chan context.Context, 1)
	backend, err := newWebUIBackend(daemonCtx, rt, nil, ctrlPath)
	if err != nil {
		t.Fatal(err)
	}
	backend.publishHook = func(ctx context.Context, peerName string) error {
		if peerName != "web-01" {
			t.Errorf("unexpected peerName %q", peerName)
		}
		capturedCtxCh <- ctx
		return nil
	}

	srv, err := webui.NewServer(cfg.WebUI, backend)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(daemonCtx, ln); err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	reqCtx, reqCancel := context.WithTimeout(context.Background(), 5*time.Second)
	body := bytes.NewBufferString(`{"content":"socks5:\n  enabled: true\n"}`)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, "http://"+ln.Addr().String()+"/api/v1/configs/node/web-01", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.WebUI.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT node config: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT status=%d, want 200", resp.StatusCode)
	}
	// Cancel the HTTP request context right after the response finishes.
	reqCancel()

	var capturedCtx context.Context
	select {
	case capturedCtx = <-capturedCtxCh:
	case <-time.After(2 * time.Second):
		t.Fatal("publishHook was not invoked")
	}

	// Give any deferred HTTP handler cleanup a moment, then confirm the context
	// passed to member-sync push is still alive (daemon context, not request ctx).
	time.Sleep(25 * time.Millisecond)
	if err := capturedCtx.Err(); err != nil {
		t.Fatalf("OnNodeChanged received a cancelled context after HTTP response: %v", err)
	}

	// Cancelling the daemon context must cancel the captured context.
	daemonCancel()
	select {
	case <-capturedCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("captured context did not cancel when daemon context cancelled")
	}
}

func TestServiceWebUIDisplayNameAndUpdateGroups(t *testing.T) {
	dir := t.TempDir()
	rootCert, rootKey := filepath.Join(dir, "root.crt"), filepath.Join(dir, "root.key")
	interCert, interKey := filepath.Join(dir, "inter.crt"), filepath.Join(dir, "inter.key")
	if _, err := pki.GenerateCA(rootCert, rootKey, "root", []string{"ops"}, 365, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.GenerateIntermediateCA(interCert, interKey, "issuer", []string{"ops"}, rootCert, rootKey, 365, 0); err != nil {
		t.Fatal(err)
	}
	roots, _, err := pki.LoadCertPool([]string{rootCert})
	if err != nil {
		t.Fatal(err)
	}
	crlSet := pki.NewCRLSet()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(dir, "state", "enroll.json")
	enrollSrv, err := enroll.NewServer(enroll.ServerOptions{
		Listen: ln.Addr().String(), PublicAddr: ln.Addr().String(),
		IssuerCertFile: interCert, IssuerKeyFile: interKey,
		CAFiles: []string{rootCert}, StateFile: stateFile,
		CertValidity: 24 * time.Hour, PendingTTL: time.Hour, MaxPending: 10,
		NamePattern: config.DefaultEnrollNamePattern, DefaultGroups: []string{"ops"},
		ServerPeerName: "center",
		Revocations:    crlSet,
		OnCRL: func(der []byte, chain []*x509.Certificate) {
			_, _ = crlSet.Add(der, chain, roots)
		},
		ClientConfig: func(string, []string) ([]byte, error) { return []byte("p2p: {}\n"), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := enrollSrv.Serve(ctx, ln); err != nil {
		t.Fatal(err)
	}
	plain, _, err := enrollSrv.CreateAuthKey([]string{"ops"}, false, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := enroll.ParseToken(enrollSrv.JoinToken(plain))
	if err != nil {
		t.Fatal(err)
	}
	nodeDir := filepath.Join(dir, "node1")
	if _, err := enroll.Join(ctx, enroll.JoinOptions{Token: tok, Dir: nodeDir, PeerName: "node1"}); err != nil {
		t.Fatal(err)
	}
	joinedCerts, err := pki.LoadCertificateFile(filepath.Join(nodeDir, "node.crt"))
	if err != nil {
		t.Fatal(err)
	}

	ctrlPath := filepath.Join(dir, "center.yml")
	ctrlYAML := `p2p:
  ca_files: [` + rootCert + `]
  node_cert_file: ` + interCert + `
  node_key_file: ` + interKey + `
enroll_server:
  enabled: true
  state_file: ` + stateFile + `
web_ui:
  enabled: true
  listen: "127.0.0.1:0"
  token: "webui-groups-test-token-123456"
`
	if err := os.WriteFile(ctrlPath, []byte(ctrlYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(ctrlPath)
	if err != nil {
		t.Fatal(err)
	}
	rt := newNodeRuntime(cfg, nil, pki.Identity{
		PeerName: "center",
		PeerID:   "12D3KooWCenter",
		Groups:   []string{"ops"},
		Roles:    []string{"config-admin"},
	}, nil)
	// Seed a stale registry record to verify PendingRenew still reflects newly assigned groups and "待重签证书".
	rt.registry.upsert(registryRecord{
		PeerName:  "node1",
		PeerID:    "12D3KooWNode1",
		Groups:    []string{"ops"},
		ExpiresAt: time.Now().Add(10 * time.Minute),
	})

	backend, err := newWebUIBackend(ctx, rt, enrollSrv, ctrlPath)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := webui.NewServer(cfg.WebUI, backend)
	if err != nil {
		t.Fatal(err)
	}
	uiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(ctx, uiLn); err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutdownCancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	doAPI := func(method, path, body string) *http.Response {
		req, err := http.NewRequestWithContext(ctx, method, "http://"+uiLn.Addr().String()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+cfg.WebUI.Token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Set display name and verify persistence across reload of webuiBackend.
	r := doAPI(http.MethodPut, "/api/v1/nodes/node1/display-name", `{"display_name":"测试边缘节点"}`)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("PUT display-name status=%d", r.StatusCode)
	}

	// Update groups and confirm old cert revoked + Nodes() shows PendingRenew & new groups.
	r = doAPI(http.MethodPut, "/api/v1/nodes/node1/groups", `{"groups":["ci","edge"]}`)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("PUT groups status=%d", r.StatusCode)
	}
	if !crlSet.IsRevoked(joinedCerts[0]) {
		t.Fatal("UpdateNodeGroups must immediately revoke the node's old certificate")
	}

	r = doAPI(http.MethodGet, "/api/v1/nodes", "")
	defer r.Body.Close()
	var nodesResp webui.NodesResponse
	if err := json.NewDecoder(r.Body).Decode(&nodesResp); err != nil {
		t.Fatal(err)
	}
	var found *webui.NodeItem
	for i := range nodesResp.Nodes {
		if nodesResp.Nodes[i].PeerName == "node1" {
			found = &nodesResp.Nodes[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("node1 missing from Nodes(): %+v", nodesResp.Nodes)
	}
	if found.DisplayName != "测试边缘节点" || !found.PendingRenew || found.ConnSummary != "待重签证书" {
		t.Fatalf("unexpected node1 view: %+v", *found)
	}
	if len(found.Groups) != 2 || found.Groups[0] != "ci" || found.Groups[1] != "edge" {
		t.Fatalf("node1 groups = %v, want [ci edge]", found.Groups)
	}

	// Reload backend from disk and verify display name persisted in webui-meta.json alongside enroll.json.
	reloadedBackend, err := newWebUIBackend(ctx, rt, enrollSrv, ctrlPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloadedBackend.metaStore.GetDisplayName("node1"); got != "测试边缘节点" {
		t.Fatalf("persisted display name after reload = %q", got)
	}
}

func TestResolveWebUIMetaPath(t *testing.T) {
	if got := resolveWebUIMetaPath(&config.Config{
		WebUI:        config.WebUIConfig{StateFile: "/custom/meta.json"},
		EnrollServer: config.EnrollServerConfig{StateFile: "/es/enroll.json"},
		P2P:          config.P2PConfig{ConfigDir: "/cfgdir"},
	}, "/etc/pnet/pnet.yml"); got != "/custom/meta.json" {
		t.Fatalf("web_ui.state_file precedence got %q", got)
	}
	if got := resolveWebUIMetaPath(&config.Config{
		EnrollServer: config.EnrollServerConfig{StateFile: "/es/enroll.json"},
		P2P:          config.P2PConfig{ConfigDir: "/cfgdir"},
	}, "/etc/pnet/pnet.yml"); got != filepath.Join("/es", "webui-meta.json") {
		t.Fatalf("enroll_server.state_file precedence got %q", got)
	}
	if got := resolveWebUIMetaPath(&config.Config{
		P2P: config.P2PConfig{ConfigDir: "/cfgdir"},
	}, "/etc/pnet/pnet.yml"); got != filepath.Join("/cfgdir", "_webui_meta.json") {
		t.Fatalf("config_dir precedence got %q", got)
	}
	if got := resolveWebUIMetaPath(&config.Config{}, "/etc/pnet/pnet.yml"); got != filepath.Join("/etc/pnet", "webui-meta.json") {
		t.Fatalf("configPath fallback got %q", got)
	}
	if got := resolveWebUIMetaPath(&config.Config{}, ""); got != "" {
		t.Fatalf("empty fallback got %q", got)
	}
}

func TestWebUINodeStatusUsesPresenceWindow(t *testing.T) {
	dir := t.TempDir()
	ctrlPath := filepath.Join(dir, "center.yml")
	ctrlYAML := `p2p:
  ca_files: [/etc/pnet/ca.crt]
  node_cert_file: /etc/pnet/center.crt
  node_key_file: /etc/pnet/center.key
web_ui:
  enabled: true
  listen: "127.0.0.1:0"
  token: "presence-window-test-token-1234"
`
	if err := os.WriteFile(ctrlPath, []byte(ctrlYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(ctrlPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rt := newNodeRuntime(cfg, nil, pki.Identity{PeerName: "center", PeerID: "12D3KooWCenter"}, nil)
	rt.registry.upsert(registryRecord{
		PeerName:  "fresh-peer",
		PeerID:    "peer-fresh",
		ExpiresAt: time.Now().Add(registryRecordTTL),
		SeenAt:    time.Now(),
	})
	rt.registry.upsert(registryRecord{
		PeerName:  "stale-peer",
		PeerID:    "peer-stale",
		ExpiresAt: time.Now().Add(registryRecordTTL),
		SeenAt:    time.Now().Add(-2 * presenceOnlineTTL),
	})

	backend, err := newWebUIBackend(context.Background(), rt, nil, ctrlPath)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]webui.NodeItem{}
	for _, n := range backend.Nodes() {
		got[n.PeerName] = n
	}
	if got["center"].Status != "online" || !got["center"].IsLocal {
		t.Fatalf("local node: %+v", got["center"])
	}
	if got["fresh-peer"].Status != "online" || got["fresh-peer"].ConnSummary != "已注册 (mesh)" {
		t.Fatalf("fresh registry peer: %+v", got["fresh-peer"])
	}
	if got["stale-peer"].Status != "offline" || got["stale-peer"].ConnSummary != "离线" {
		t.Fatalf("stale registry peer still looks online: %+v", got["stale-peer"])
	}
}
