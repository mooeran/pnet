package service

import (
	"os"
	"path/filepath"
	"testing"

	"pnet/config"
	"pnet/pki"
)

// newMinimalRuntime builds a nodeRuntime with just enough fields to exercise
// buildConfigSupplement behavior after config sync moved fully to member sync.
// No libp2p host or network is involved.
func newMinimalRuntime(cfg *config.Config, peerName string) *nodeRuntime {
	return &nodeRuntime{
		cfg:       cfg,
		identity:  pki.Identity{PeerName: peerName},
		mergedCfg: cfg,
		policy:    cfg.P2P.Policy,
	}
}

// TestBuildConfigSupplement_NoConfigDir verifies that when ConfigDir is empty
// config sync carries no policy and no resources.
func TestBuildConfigSupplement_NoConfigDir(t *testing.T) {
	cfg := &config.Config{
		P2P: config.P2PConfig{
			Policy: config.PolicyConfig{
				DeniedPeerNames: []string{"evil"},
			},
		},
	}
	rt := newMinimalRuntime(cfg, "me")
	got, err := rt.buildConfigSupplement("me")
	if err != nil {
		t.Fatalf("buildConfigSupplement: %v", err)
	}
	if len(got.Resources) != 0 {
		t.Errorf("expected no resources, got %d", len(got.Resources))
	}
	if len(got.P2P.Policy.DeniedPeerNames) != 0 || len(got.P2P.Policy.DeniedGroups) != 0 || len(got.P2P.Policy.CRLFiles) != 0 {
		t.Errorf("config supplement unexpectedly contains policy: %+v", got.P2P.Policy)
	}
}

// TestBuildConfigSupplement_WithFile verifies that a <peername>.yml file in
// ConfigDir is loaded and its Resources/Ftun are included in the supplement.
func TestBuildConfigSupplement_WithFile(t *testing.T) {
	dir := t.TempDir()
	yml := `
p2p:
  external_addrs:
    - /ip4/203.0.113.10/tcp/4101
resources:
  - name: db
    listen: "127.0.0.1:5432"
ftun:
  - listen: "127.0.0.1:15432"
    target: "$other.db"
httptun:
  enabled: true
  server:
    enabled: true
    listen: "127.0.0.1:18081"
    tunnel_path: "/_tunnel/alice"
    allow_targets:
      - "127.0.0.1:5432"
reverse_proxy:
  enabled: true
  listen: "127.0.0.1:15280"
  routes:
    frontend.example.com:
      - path: /
        target: /
        backends:
          - origin.example.com:443
        tls_backend: true
        tls_insecure_skip_verify: true
`
	if err := os.WriteFile(filepath.Join(dir, "alice.yml"), []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		P2P: config.P2PConfig{
			ConfigDir: dir,
			Policy: config.PolicyConfig{
				DeniedPeerNames: []string{"evil"},
			},
		},
	}
	rt := newMinimalRuntime(cfg, "me")
	got, err := rt.buildConfigSupplement("alice")
	if err != nil {
		t.Fatalf("buildConfigSupplement: %v", err)
	}
	if len(got.P2P.ExternalAddrs) != 1 || got.P2P.ExternalAddrs[0] != "/ip4/203.0.113.10/tcp/4101" {
		t.Errorf("expected external_addrs in supplement, got %+v", got.P2P.ExternalAddrs)
	}
	if len(got.Resources) != 1 || got.Resources[0].Name != "db" {
		t.Errorf("expected resource 'db', got %+v", got.Resources)
	}
	if len(got.Ftun) != 1 {
		t.Errorf("expected 1 ftun entry, got %d", len(got.Ftun))
	}
	if !got.HttpTun.Enabled {
		t.Fatal("expected httptun in supplement")
	}
	if got.HttpTun.Server.TunnelPath != "/_tunnel/alice" {
		t.Errorf("expected httptun tunnel_path in supplement, got %q", got.HttpTun.Server.TunnelPath)
	}
	if len(got.HttpTun.Server.AllowTargets) != 1 || got.HttpTun.Server.AllowTargets[0] != "127.0.0.1:5432" {
		t.Errorf("expected httptun allow_targets in supplement, got %+v", got.HttpTun.Server.AllowTargets)
	}
	if !got.Reverse.Enabled {
		t.Fatal("expected reverse_proxy in supplement")
	}
	if got.Reverse.Listen != "127.0.0.1:15280" {
		t.Errorf("expected reverse_proxy listen in supplement, got %q", got.Reverse.Listen)
	}
	routes := got.Reverse.Routes["frontend.example.com"]
	if len(routes) != 1 || !routes[0].TLSBackend || len(routes[0].Backends) != 1 {
		t.Errorf("expected reverse_proxy route in supplement, got %+v", got.Reverse.Routes)
	}
	if len(got.P2P.Policy.DeniedPeerNames) != 0 || len(got.P2P.Policy.DeniedGroups) != 0 || len(got.P2P.Policy.CRLFiles) != 0 {
		t.Errorf("config supplement unexpectedly contains policy: %+v", got.P2P.Policy)
	}
}

// TestBuildConfigSupplement_MissingFile verifies that a missing per-node file
// is silently treated as an empty supplement (no error, no crash).
func TestBuildConfigSupplement_MissingFile(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		P2P: config.P2PConfig{ConfigDir: dir},
	}
	rt := newMinimalRuntime(cfg, "me")
	got, err := rt.buildConfigSupplement("nobody")
	if err != nil {
		t.Fatalf("buildConfigSupplement: %v", err)
	}
	if len(got.Resources) != 0 {
		t.Errorf("expected no resources for missing file, got %d", len(got.Resources))
	}
}

// TestSelfSyncDoesNotMutateCfg verifies that buildConfigSupplement never
// modifies the original cfg (global policy defensive copy).
func TestSelfSyncDoesNotMutateCfg(t *testing.T) {
	cfg := &config.Config{
		P2P: config.P2PConfig{
			Policy: config.PolicyConfig{
				DeniedPeerNames: []string{"a"},
			},
		},
	}
	rt := newMinimalRuntime(cfg, "me")
	got, err := rt.buildConfigSupplement("me")
	if err != nil {
		t.Fatalf("buildConfigSupplement: %v", err)
	}
	if len(got.P2P.Policy.DeniedPeerNames) != 0 {
		t.Fatalf("config supplement unexpectedly contains policy: %+v", got.P2P.Policy)
	}
	if cfg.P2P.Policy.DeniedPeerNames[0] != "a" {
		t.Error("buildConfigSupplement mutated original cfg policy slice")
	}
}
