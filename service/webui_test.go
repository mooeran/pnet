package service

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pnet/config"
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
	backend := newWebUIBackend(daemonCtx, rt, nil, ctrlPath)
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
