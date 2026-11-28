package configmerge

import (
	"testing"

	"pnet/config"
)

func TestMerge_NilRemote(t *testing.T) {
	local := &config.Config{
		P2P: config.P2PConfig{BootAddrs: []string{"test"}},
	}
	got := Merge(local, nil)
	if got != local {
		t.Fatal("nil remote should return local unchanged")
	}
}

func TestMerge_LocalWins(t *testing.T) {
	local := &config.Config{
		P2P: config.P2PConfig{
			Policy: config.PolicyConfig{
				DeniedPeerNames: []string{"bad-actor"},
			},
			RelayPeerNames: []string{"relay1"},
		},
		Resources: []config.ResourceConfig{
			{Name: "db", Type: "tcp", Target: "127.0.0.1:5432"},
		},
	}
	remote := &config.Config{
		P2P: config.P2PConfig{
			Policy: config.PolicyConfig{
				DeniedPeerNames: []string{"another-bad"},
				DeniedGroups:    []string{"evil-corp"},
			},
			RelayPeerNames: []string{"relay2"},
		},
		Resources: []config.ResourceConfig{
			// same name as local — should NOT overwrite
			{Name: "db", Type: "tcp", Target: "10.0.0.1:5432"},
			// new resource from remote — should be added
			{Name: "cache", Type: "tcp", Target: "127.0.0.1:6379"},
		},
	}

	got := Merge(local, remote)

	// policy: union of both
	if len(got.P2P.Policy.DeniedPeerNames) != 2 {
		t.Errorf("DeniedPeerNames: want 2, got %d: %v", len(got.P2P.Policy.DeniedPeerNames), got.P2P.Policy.DeniedPeerNames)
	}
	if got.P2P.Policy.DeniedPeerNames[0] != "bad-actor" {
		t.Errorf("local entry should come first, got %v", got.P2P.Policy.DeniedPeerNames)
	}
	if len(got.P2P.Policy.DeniedGroups) != 1 || got.P2P.Policy.DeniedGroups[0] != "evil-corp" {
		t.Errorf("DeniedGroups: want [evil-corp], got %v", got.P2P.Policy.DeniedGroups)
	}

	// relay peer names: union, local order first
	if len(got.P2P.RelayPeerNames) != 2 {
		t.Errorf("RelayPeerNames: want 2, got %d", len(got.P2P.RelayPeerNames))
	}
	if got.P2P.RelayPeerNames[0] != "relay1" {
		t.Errorf("RelayPeerNames[0] should be relay1, got %v", got.P2P.RelayPeerNames[0])
	}

	// resources: local db kept, cache added from remote
	if len(got.Resources) != 2 {
		t.Errorf("Resources: want 2, got %d", len(got.Resources))
	}
	if got.Resources[0].Target != "127.0.0.1:5432" {
		t.Errorf("local db target should win, got %s", got.Resources[0].Target)
	}
	if got.Resources[1].Name != "cache" {
		t.Errorf("remote cache resource should be added, got %s", got.Resources[1].Name)
	}
}

func TestMerge_LocalNotMutated(t *testing.T) {
	local := &config.Config{
		P2P: config.P2PConfig{
			Policy: config.PolicyConfig{
				DeniedPeerNames: []string{"a"},
			},
		},
	}
	remote := &config.Config{
		P2P: config.P2PConfig{
			Policy: config.PolicyConfig{
				DeniedPeerNames: []string{"b"},
			},
		},
	}
	original := append([]string(nil), local.P2P.Policy.DeniedPeerNames...)
	Merge(local, remote)
	if len(local.P2P.Policy.DeniedPeerNames) != len(original) {
		t.Error("local config was mutated by Merge")
	}
}

func TestMerge_EmptyLocal(t *testing.T) {
	local := &config.Config{}
	remote := &config.Config{
		P2P: config.P2PConfig{
			RelayPeerNames: []string{"center"},
			Policy: config.PolicyConfig{
				DeniedPeerNames: []string{"evil"},
			},
		},
		Resources: []config.ResourceConfig{
			{Name: "svc", Type: "tcp", Target: "127.0.0.1:8080"},
		},
	}
	got := Merge(local, remote)
	if len(got.P2P.RelayPeerNames) != 1 || got.P2P.RelayPeerNames[0] != "center" {
		t.Errorf("expected remote relay names, got %v", got.P2P.RelayPeerNames)
	}
	if len(got.Resources) != 1 {
		t.Errorf("expected 1 resource from remote, got %d", len(got.Resources))
	}
}

func TestMerge_DedupStringSlice(t *testing.T) {
	local := &config.Config{
		P2P: config.P2PConfig{
			RelayPeerNames: []string{"a", "b"},
		},
	}
	remote := &config.Config{
		P2P: config.P2PConfig{
			RelayPeerNames: []string{"b", "c"},
		},
	}
	got := Merge(local, remote)
	want := []string{"a", "b", "c"}
	if len(got.P2P.RelayPeerNames) != len(want) {
		t.Fatalf("want %v, got %v", want, got.P2P.RelayPeerNames)
	}
	for i, v := range want {
		if got.P2P.RelayPeerNames[i] != v {
			t.Errorf("[%d] want %q, got %q", i, v, got.P2P.RelayPeerNames[i])
		}
	}
}

func TestMerge_ExternalAddrsUnion(t *testing.T) {
	local := &config.Config{
		P2P: config.P2PConfig{
			ExternalAddrs: []string{"/ip4/192.0.2.1/tcp/4101"},
		},
	}
	remote := &config.Config{
		P2P: config.P2PConfig{
			ExternalAddrs: []string{"/ip4/192.0.2.1/tcp/4101", "/ip4/198.51.100.2/tcp/4101"},
		},
	}
	got := Merge(local, remote)
	want := []string{"/ip4/192.0.2.1/tcp/4101", "/ip4/198.51.100.2/tcp/4101"}
	if len(got.P2P.ExternalAddrs) != len(want) {
		t.Fatalf("want %v, got %v", want, got.P2P.ExternalAddrs)
	}
	for i, v := range want {
		if got.P2P.ExternalAddrs[i] != v {
			t.Errorf("[%d] want %q, got %q", i, v, got.P2P.ExternalAddrs[i])
		}
	}
}

// ── ftun merge tests ────────────────────────────────────────────────────────

func TestMerge_FtunUnion(t *testing.T) {
	local := &config.Config{
		Ftun: []config.FtunConfig{
			{Listen: "127.0.0.1:10001", Target: "127.0.0.1:20001"},
		},
	}
	remote := &config.Config{
		Ftun: []config.FtunConfig{
			// same listen addr as local – remote target must NOT win
			{Listen: "127.0.0.1:10001", Target: "127.0.0.1:99999"},
			// new entry – must be appended
			{Listen: "127.0.0.1:10002", Target: "127.0.0.1:20002"},
		},
	}
	got := Merge(local, remote)
	if len(got.Ftun) != 2 {
		t.Fatalf("want 2 ftun entries, got %d: %+v", len(got.Ftun), got.Ftun)
	}
	if got.Ftun[0].Target != "127.0.0.1:20001" {
		t.Errorf("local ftun target should win, got %s", got.Ftun[0].Target)
	}
	if got.Ftun[1].Listen != "127.0.0.1:10002" {
		t.Errorf("remote new ftun entry not appended, got %+v", got.Ftun[1])
	}
}

func TestMerge_FtunOnlyRemote(t *testing.T) {
	local := &config.Config{}
	remote := &config.Config{
		Ftun: []config.FtunConfig{
			{Listen: "127.0.0.1:10003", Target: "127.0.0.1:20003"},
		},
	}
	got := Merge(local, remote)
	if len(got.Ftun) != 1 {
		t.Fatalf("want 1 ftun entry from remote, got %d", len(got.Ftun))
	}
	if got.Ftun[0].Listen != "127.0.0.1:10003" {
		t.Errorf("unexpected ftun entry: %+v", got.Ftun[0])
	}
}

// ── socks5 / http / sni merge tests ─────────────────────────────────────────

func TestMerge_SocksRemoteFillsWhenLocalDisabled(t *testing.T) {
	local := &config.Config{}
	remote := &config.Config{
		Socks5: config.SocksProxyConfig{Enabled: true, Listen: "127.0.0.1:1234"},
	}
	got := Merge(local, remote)
	if !got.Socks5.Enabled {
		t.Error("remote socks5 should fill when local is disabled")
	}
	if got.Socks5.Listen != "127.0.0.1:1234" {
		t.Errorf("remote socks5 listen not applied, got %q", got.Socks5.Listen)
	}
}

func TestMerge_SocksLocalWinsWhenEnabled(t *testing.T) {
	local := &config.Config{
		Socks5: config.SocksProxyConfig{Enabled: true, Listen: "127.0.0.1:1080"},
	}
	remote := &config.Config{
		Socks5: config.SocksProxyConfig{Enabled: true, Listen: "127.0.0.1:9999"},
	}
	got := Merge(local, remote)
	if got.Socks5.Listen != "127.0.0.1:1080" {
		t.Errorf("local socks5 should win, got %q", got.Socks5.Listen)
	}
}

func TestMerge_HttpRemoteFillsWhenLocalDisabled(t *testing.T) {
	local := &config.Config{}
	remote := &config.Config{
		Http: config.HttpProxyConfig{Enabled: true, Listen: "127.0.0.1:8888"},
	}
	got := Merge(local, remote)
	if !got.Http.Enabled {
		t.Error("remote http should fill when local is disabled")
	}
	if got.Http.Listen != "127.0.0.1:8888" {
		t.Errorf("remote http listen not applied, got %q", got.Http.Listen)
	}
}

func TestMerge_HttpLocalWinsWhenEnabled(t *testing.T) {
	local := &config.Config{
		Http: config.HttpProxyConfig{Enabled: true, Listen: "127.0.0.1:8080"},
	}
	remote := &config.Config{
		Http: config.HttpProxyConfig{Enabled: true, Listen: "127.0.0.1:9090"},
	}
	got := Merge(local, remote)
	if got.Http.Listen != "127.0.0.1:8080" {
		t.Errorf("local http should win, got %q", got.Http.Listen)
	}
}

func TestMerge_HttpTunRemoteFillsWhenLocalDisabled(t *testing.T) {
	local := &config.Config{}
	remote := &config.Config{
		HttpTun: config.HttpTunConfig{
			Enabled: true,
			Server: config.HttpTunServerConfig{
				Enabled:      true,
				Listen:       "127.0.0.1:18081",
				TunnelPath:   "/_tunnel/node1",
				AllowTargets: []string{"127.0.0.1:5432"},
			},
		},
	}

	got := Merge(local, remote)
	if !got.HttpTun.Enabled {
		t.Fatal("remote httptun should fill when local is disabled")
	}
	if got.HttpTun.Server.Listen != "127.0.0.1:18081" {
		t.Fatalf("remote httptun listen not applied, got %q", got.HttpTun.Server.Listen)
	}
	if len(got.HttpTun.Server.AllowTargets) != 1 || got.HttpTun.Server.AllowTargets[0] != "127.0.0.1:5432" {
		t.Fatalf("remote httptun allow_targets not applied, got %+v", got.HttpTun.Server.AllowTargets)
	}
}

func TestMerge_HttpTunLocalWinsWhenEnabled(t *testing.T) {
	local := &config.Config{
		HttpTun: config.HttpTunConfig{
			Enabled: true,
			Server: config.HttpTunServerConfig{
				Enabled:      true,
				Listen:       "127.0.0.1:28081",
				TunnelPath:   "/_tunnel/local",
				AllowTargets: []string{"127.0.0.1:15432"},
			},
		},
	}
	remote := &config.Config{
		HttpTun: config.HttpTunConfig{
			Enabled: true,
			Server: config.HttpTunServerConfig{
				Enabled:      true,
				Listen:       "127.0.0.1:18081",
				TunnelPath:   "/_tunnel/remote",
				AllowTargets: []string{"127.0.0.1:5432"},
			},
		},
	}

	got := Merge(local, remote)
	if got.HttpTun.Server.Listen != "127.0.0.1:28081" {
		t.Fatalf("local httptun should win, got %q", got.HttpTun.Server.Listen)
	}
	if got.HttpTun.Server.TunnelPath != "/_tunnel/local" {
		t.Fatalf("local tunnel_path should win, got %q", got.HttpTun.Server.TunnelPath)
	}
	if len(got.HttpTun.Server.AllowTargets) != 1 || got.HttpTun.Server.AllowTargets[0] != "127.0.0.1:15432" {
		t.Fatalf("local allow_targets should win, got %+v", got.HttpTun.Server.AllowTargets)
	}
}

func TestMerge_SniRemoteFillsWhenLocalDisabled(t *testing.T) {
	local := &config.Config{}
	remote := &config.Config{
		Sni: config.SniProxyConfig{
			Enabled: true,
			Listen:  "0.0.0.0:8443",
			Routes:  []config.SniRouteConfig{{SNI: "db.example.com", Backend: "127.0.0.1:5443"}},
		},
	}
	got := Merge(local, remote)
	if !got.Sni.Enabled {
		t.Error("remote sni should fill when local is disabled")
	}
	if got.Sni.Listen != "0.0.0.0:8443" {
		t.Errorf("remote sni listen not applied, got %q", got.Sni.Listen)
	}
	if len(got.Sni.Routes) != 1 || got.Sni.Routes[0].SNI != "db.example.com" {
		t.Errorf("remote sni routes not applied, got %+v", got.Sni.Routes)
	}
}

func TestMerge_SniMergesWhenBothEnabled(t *testing.T) {
	local := &config.Config{
		Sni: config.SniProxyConfig{
			Enabled:     true,
			Listen:      "0.0.0.0:443",
			TlsKey:      "/local/key.pem",
			TlsClientCA: "/local/ca.pem",
			Routes: []config.SniRouteConfig{
				{SNI: "local.example.com", Backend: "127.0.0.1:443", PlainBackend: true},
				{SNI: "conflict.example.com", Backend: "127.0.0.1:444", PlainBackend: true},
			},
		},
	}
	remote := &config.Config{
		Sni: config.SniProxyConfig{
			Enabled: true,
			Listen:  "0.0.0.0:9443",
			TlsCert: "/remote/cert.pem",
			Routes: []config.SniRouteConfig{
				{SNI: "remote.example.com", Backend: "127.0.0.1:9443", TLSBridge: true},
				{SNI: "conflict.example.com", Backend: "127.0.0.1:9999", TLSBridge: true},
			},
		},
	}
	got := Merge(local, remote)
	if got.Sni.Listen != "0.0.0.0:9443" {
		t.Errorf("remote sni listen should win when set, got %q", got.Sni.Listen)
	}
	if got.Sni.TlsCert != "/remote/cert.pem" {
		t.Errorf("remote tls_cert should win when set, got %q", got.Sni.TlsCert)
	}
	if got.Sni.TlsKey != "/local/key.pem" {
		t.Errorf("local tls_key should fill when remote omits it, got %q", got.Sni.TlsKey)
	}
	if got.Sni.TlsClientCA != "/local/ca.pem" {
		t.Errorf("local tls_client_ca should fill when remote omits it, got %q", got.Sni.TlsClientCA)
	}
	if len(got.Sni.Routes) != 3 {
		t.Fatalf("expected 3 merged sni routes, got %+v", got.Sni.Routes)
	}
	if got.Sni.Routes[0].SNI != "local.example.com" {
		t.Errorf("expected local route first, got %+v", got.Sni.Routes)
	}
	if got.Sni.Routes[1].SNI != "conflict.example.com" || got.Sni.Routes[1].Backend != "127.0.0.1:444" {
		t.Errorf("expected local conflicting route to win, got %+v", got.Sni.Routes[1])
	}
	if got.Sni.Routes[2].SNI != "remote.example.com" {
		t.Errorf("expected remote unique route appended, got %+v", got.Sni.Routes)
	}
}

func TestMerge_SniRemoteWinsWholeConfigWhenLocalDisabled(t *testing.T) {
	local := &config.Config{
		Sni: config.SniProxyConfig{
			Enabled:     false,
			Listen:      "0.0.0.0:443",
			TlsKey:      "/local/key.pem",
			TlsClientCA: "/local/ca.pem",
			Routes: []config.SniRouteConfig{
				{SNI: "local.example.com", Backend: "127.0.0.1:443", PlainBackend: true},
			},
		},
	}
	remote := &config.Config{
		Sni: config.SniProxyConfig{
			Enabled: true,
			Listen:  "0.0.0.0:9443",
			TlsCert: "/remote/cert.pem",
			Routes: []config.SniRouteConfig{
				{SNI: "remote.example.com", Backend: "127.0.0.1:9443", TLSBridge: true},
			},
		},
	}
	got := Merge(local, remote)
	if got.Sni.Listen != "0.0.0.0:9443" {
		t.Errorf("remote sni listen should win, got %q", got.Sni.Listen)
	}
	if got.Sni.TlsKey != "" {
		t.Errorf("disabled local tls_key should not backfill remote config, got %q", got.Sni.TlsKey)
	}
	if got.Sni.TlsClientCA != "" {
		t.Errorf("disabled local tls_client_ca should not backfill remote config, got %q", got.Sni.TlsClientCA)
	}
	if len(got.Sni.Routes) != 1 || got.Sni.Routes[0].SNI != "remote.example.com" {
		t.Errorf("expected remote routes only, got %+v", got.Sni.Routes)
	}
}

func TestMerge_SniLocalWinsWholeConfigWhenRemoteDisabled(t *testing.T) {
	local := &config.Config{
		Sni: config.SniProxyConfig{
			Enabled: true,
			Listen:  "0.0.0.0:443",
			Routes: []config.SniRouteConfig{
				{SNI: "local.example.com", Backend: "127.0.0.1:443", PlainBackend: true},
			},
		},
	}
	remote := &config.Config{
		Sni: config.SniProxyConfig{
			Enabled: false,
			Listen:  "0.0.0.0:9443",
			TlsCert: "/remote/cert.pem",
			Routes: []config.SniRouteConfig{
				{SNI: "remote.example.com", Backend: "127.0.0.1:9443", TLSBridge: true},
			},
		},
	}
	got := Merge(local, remote)
	if got.Sni.Listen != "0.0.0.0:443" {
		t.Errorf("local sni listen should win, got %q", got.Sni.Listen)
	}
	if got.Sni.TlsCert != "" {
		t.Errorf("disabled remote tls_cert should not override local config, got %q", got.Sni.TlsCert)
	}
	if len(got.Sni.Routes) != 1 || got.Sni.Routes[0].SNI != "local.example.com" {
		t.Errorf("expected local routes only, got %+v", got.Sni.Routes)
	}
}

func TestMerge_LocalNotMutatedProxyFields(t *testing.T) {
	local := &config.Config{
		Ftun: []config.FtunConfig{{Listen: "127.0.0.1:10010", Target: "127.0.0.1:20010"}},
	}
	remote := &config.Config{
		Ftun:   []config.FtunConfig{{Listen: "127.0.0.1:10011", Target: "127.0.0.1:20011"}},
		Socks5: config.SocksProxyConfig{Enabled: true, Listen: "127.0.0.1:1080"},
	}
	origFtunLen := len(local.Ftun)
	Merge(local, remote)
	if len(local.Ftun) != origFtunLen {
		t.Error("local.Ftun was mutated by Merge")
	}
	if local.Socks5.Enabled {
		t.Error("local.Socks5 was mutated by Merge")
	}
}

func TestMerge_ReverseRemoteFillsWhenLocalDisabled(t *testing.T) {
	local := &config.Config{}
	remote := &config.Config{
		Reverse: config.ReverseProxyConfig{
			Enabled: true,
			Listen:  "127.0.0.1:18080",
			Routes: map[string][]config.ReverseRouteConfig{
				"*": {
					{Path: "^/api/(.*)$", Target: "/$1", Backends: []string{"127.0.0.1:3000"}},
				},
			},
		},
	}

	got := Merge(local, remote)
	if !got.Reverse.Enabled {
		t.Fatal("remote reverse_proxy should fill when local is disabled")
	}
	if got.Reverse.Listen != "127.0.0.1:18080" {
		t.Fatalf("reverse listen = %q, want 127.0.0.1:18080", got.Reverse.Listen)
	}
	if len(got.Reverse.Routes["*"]) != 1 {
		t.Fatalf("expected one reverse route, got %+v", got.Reverse.Routes)
	}
}

func TestMerge_ReverseLocalWinsWhenEnabled(t *testing.T) {
	local := &config.Config{
		Reverse: config.ReverseProxyConfig{
			Enabled: true,
			Listen:  "127.0.0.1:28080",
			Routes: map[string][]config.ReverseRouteConfig{
				"*": {
					{Path: "^/local$", Target: "/local", Backends: []string{"127.0.0.1:3200"}},
				},
			},
		},
	}
	remote := &config.Config{
		Reverse: config.ReverseProxyConfig{
			Enabled: true,
			Listen:  "127.0.0.1:18080",
			Routes: map[string][]config.ReverseRouteConfig{
				"*": {
					{Path: "^/remote$", Target: "/remote", Backends: []string{"127.0.0.1:3300"}},
				},
			},
		},
	}

	got := Merge(local, remote)
	if got.Reverse.Listen != "127.0.0.1:28080" {
		t.Fatalf("local reverse listen should win, got %q", got.Reverse.Listen)
	}
	routes := got.Reverse.Routes["*"]
	if len(routes) != 1 || routes[0].Path != "^/local$" {
		t.Fatalf("local reverse routes should win, got %+v", got.Reverse.Routes)
	}
}

func TestMerge_ACL(t *testing.T) {
	remoteACL := &config.ACLConfig{
		DefaultPolicy: config.ACLDefaultDeny,
		Groups:        map[string][]string{"temp": {"node-1"}},
		ACLs: []config.ACLRule{
			{Action: "accept", Src: []string{"group:temp"}, Dst: []string{"peer:center:control"}},
		},
	}

	// Remote ACL adopted when local ACL is nil
	localEmpty := &config.Config{}
	got := Merge(localEmpty, &config.Config{P2P: config.P2PConfig{ACL: remoteACL}})
	if got.P2P.ACL == nil || got.P2P.ACL.DefaultPolicy != config.ACLDefaultDeny || len(got.P2P.ACL.ACLs) != 1 {
		t.Fatalf("expected remote ACL to be merged, got %+v", got.P2P.ACL)
	}
	// Mutating merged ACL must not mutate remote ACL
	got.P2P.ACL.Groups["temp"][0] = "changed"
	if remoteACL.Groups["temp"][0] != "node-1" {
		t.Fatal("merged ACL shares slice with remote ACL")
	}

	// Local ACL wins when both set
	localACL := &config.ACLConfig{
		DefaultPolicy: config.ACLDefaultSameGroup,
		ACLs: []config.ACLRule{
			{Action: "deny", Src: []string{"*"}, Dst: []string{"peer:self:secret"}},
		},
	}
	localSet := &config.Config{P2P: config.P2PConfig{ACL: localACL}}
	got2 := Merge(localSet, &config.Config{P2P: config.P2PConfig{ACL: remoteACL}})
	if got2.P2P.ACL == nil || got2.P2P.ACL.DefaultPolicy != config.ACLDefaultSameGroup || len(got2.P2P.ACL.ACLs) != 1 || got2.P2P.ACL.ACLs[0].Action != "deny" {
		t.Fatalf("local ACL should win, got %+v", got2.P2P.ACL)
	}
	got2.P2P.ACL.ACLs[0].Action = "mutated"
	if localACL.ACLs[0].Action != "deny" {
		t.Fatal("merged ACL mutated local ACL")
	}

	// Nil remote ACL with nil local ACL clears ACL cleanly
	got3 := Merge(localEmpty, &config.Config{})
	if got3.P2P.ACL != nil {
		t.Fatalf("expected nil ACL when both local and remote are nil, got %+v", got3.P2P.ACL)
	}
}
