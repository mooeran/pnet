package config

import (
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestHTTPTunListenValidation(t *testing.T) {
	server := HttpTunServerConfig{Enabled: true, TunnelPath: "/tun", AllowTargets: []string{"@target"}}
	client := HttpTunClientEntry{ServerURL: "http://localhost", TunnelPath: "/tun", Target: "@target"}
	for _, test := range []struct {
		addr  string
		valid bool
	}{
		{":0", true}, {"localhost:http", true}, {"127.0.0.1:", true},
		{"[::1]:0", true}, {"[fe80::1%eth0]:8080", true},
		{"/tmp/http tunnel.sock", true}, {"unix:///tmp/socket", true}, {"unix://tmp/socket", true},
		{"@local", true}, {"@local:123", true},
		{"", false}, {"localhost", false}, {"::1:80", false}, {"@", false},
		{"@two words", false}, {"/", false}, {"unix://", false}, {"unix:///", false}, {" @local", false},
	} {
		t.Run(test.addr, func(t *testing.T) {
			server.Listen, client.Listen = test.addr, test.addr
			configs := []struct {
				cfg   HttpTunConfig
				field string
			}{
				{HttpTunConfig{Enabled: true, Server: server}, "httptun.server.listen"},
				{HttpTunConfig{Enabled: true, Clients: []HttpTunClientEntry{client}}, "httptun.clients[0].listen"},
			}
			for _, tc := range configs {
				err := tc.cfg.Validate()
				if test.valid && err != nil {
					t.Errorf("%s rejected %q: %v", tc.field, test.addr, err)
				}
				if !test.valid && (err == nil || !strings.Contains(err.Error(), tc.field)) {
					t.Errorf("%s accepted %q or did not identify the field: %v", tc.field, test.addr, err)
				}
			}
		})
	}
}

func TestHTTPTunStatsAndFeedbackConfig(t *testing.T) {
	var cfg HttpTunConfig
	err := yaml.Unmarshal([]byte(`
enabled: true
server:
  enabled: true
  listen: '127.0.0.1:18080'
  tunnel_path: /tun
  allow_targets: [target]
  session_stats:
    enabled: true
    interval: 90s
clients:
  - listen: '127.0.0.1:25432'
    server_url: https://example.com
    tunnel_path: /tun
    target: target
    edge_feedback: observe
    session_stats:
      enabled: true
`), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	server, client := cfg.Server, cfg.Clients[0]
	if interval, err := server.SessionStats.ParseInterval(); err != nil || !server.SessionStats.Enabled || interval != 90*time.Second {
		t.Fatalf("server summary: %+v, interval %v, error %v", server.SessionStats, interval, err)
	}
	if interval, err := client.SessionStats.ParseInterval(); err != nil || !client.SessionStats.Enabled || interval != 5*time.Minute {
		t.Fatalf("client summary: %+v, interval %v, error %v", client.SessionStats, interval, err)
	}
	if (HttpTunSessionStats{}).Enabled {
		t.Fatal("summary enabled by default")
	}
	for _, mode := range []string{"", "off", "observe", "enforce", "unknown", "OBSERVE"} {
		client.EdgeFeedback = mode
		err := client.Validate()
		valid := mode == "" || mode == "off" || mode == "observe" || mode == "enforce"
		if valid && err != nil || !valid && (err == nil || !strings.Contains(err.Error(), "edge_feedback")) {
			t.Fatalf("edge_feedback %q validation = %v", mode, err)
		}
	}
	client.EdgeFeedback = "off"
	for _, interval := range []string{"0s", "-1m", "invalid"} {
		server.SessionStats.Interval, client.SessionStats.Interval = interval, interval
		for _, err := range []error{server.Validate(), client.Validate()} {
			if err == nil || !strings.Contains(err.Error(), "session_stats.interval") {
				t.Fatalf("interval %q validation = %v", interval, err)
			}
		}
	}
}

func TestHttpTunConfigValidateServer(t *testing.T) {
	cfg := HttpTunConfig{
		Enabled: true,
		Server: HttpTunServerConfig{
			Enabled:            true,
			Listen:             "127.0.0.1:8080",
			TunnelPath:         "/_tunnel/test",
			AllowTargets:       []string{"127.0.0.1:5432"},
			SessionIdleTimeout: "60s",
			DialTimeout:        "3s",
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid server config, got %v", err)
	}

	cfg.Server.AllowTargets = nil
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected allow_targets validation error")
	}
}

func TestHttpTunConfigValidateServerProxyPass(t *testing.T) {
	baseCfg := func(proxypass string) HttpTunConfig {
		return HttpTunConfig{
			Enabled: true,
			Server: HttpTunServerConfig{
				Enabled:      true,
				Listen:       "127.0.0.1:8080",
				TunnelPath:   "/_tunnel/test",
				ProxyPass:    proxypass,
				AllowTargets: []string{"127.0.0.1:5432"},
			},
		}
	}

	valid := []string{"", "http://127.0.0.1:9000", "https://example.com/base"}
	for _, proxypass := range valid {
		if err := baseCfg(proxypass).Validate(); err != nil {
			t.Fatalf("expected valid proxypass %q, got %v", proxypass, err)
		}
	}

	invalid := []string{"127.0.0.1:9000", "ws://127.0.0.1:9000", "http://", "https://user:password@example.com", "https://example.com?token=secret"}
	for _, proxypass := range invalid {
		if err := baseCfg(proxypass).Validate(); err == nil {
			t.Fatalf("expected invalid proxypass %q to fail", proxypass)
		}
	}
}

func TestHttpTunConfigValidateClients(t *testing.T) {
	enableHTTP3 := true
	cfg := HttpTunConfig{
		Enabled: true,
		Clients: []HttpTunClientEntry{
			{
				Name:       "db-main",
				Listen:     "127.0.0.1:15432",
				ServerURL:  "https://example.com",
				TunnelPath: "/_tunnel/test",
				Target:     "127.0.0.1:5432",

				EnableHTTP3: &enableHTTP3,
				DialTimeout: "2s",
			},
			{
				Name:       "db-replica",
				Listen:     "127.0.0.1:15433",
				ServerURL:  "https://example.com",
				TunnelPath: "/_tunnel/test2",
				Target:     "127.0.0.1:5433",

				DialTimeout: "2s",
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid client config, got %v", err)
	}
	if !cfg.Clients[0].HTTP3Enabled() || !cfg.Clients[1].HTTP3Enabled() {
		t.Fatal("expected HTTP/3 enabled explicitly and by default")
	}
	disableHTTP3 := false
	cfg.Clients[1].EnableHTTP3 = &disableHTTP3
	if cfg.Clients[1].HTTP3Enabled() {
		t.Fatal("expected explicit HTTP/3 disable to be honored")
	}

}

func TestHttpTunClientRejectsSensitiveOrAmbiguousServerURL(t *testing.T) {
	base := HttpTunClientEntry{
		Listen:     "127.0.0.1:15432",
		TunnelPath: "/_tunnel/test",
		Target:     "127.0.0.1:5432",
	}
	for _, serverURL := range []string{
		"https://user:password@example.com",
		"https://example.com?token=secret",
		"https://example.com/#fragment",
		"ftp://example.com",
		"https://",
	} {
		entry := base
		entry.ServerURL = serverURL
		if err := entry.Validate(); err == nil {
			t.Fatalf("expected server_url %q to be rejected", serverURL)
		}
	}

	base.ServerURL = "https://example.com/base"
	if err := base.Validate(); err != nil {
		t.Fatalf("expected path-only server_url to be valid: %v", err)
	}
}

func TestHttpTunConfigValidateEnabledRequiresServerOrClients(t *testing.T) {
	cfg := HttpTunConfig{Enabled: true}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when no server or clients configured")
	}
}

func TestHttpTunConfigValidateClientSocks5Proxy(t *testing.T) {
	base := func(proxy string) HttpTunConfig {
		return HttpTunConfig{
			Enabled: true,
			Clients: []HttpTunClientEntry{
				{
					Name:       "db-main",
					Listen:     "127.0.0.1:15432",
					ServerURL:  "https://example.com",
					TunnelPath: "/_tunnel/test",
					Target:     "127.0.0.1:5432",

					Socks5Proxy: proxy,
				},
			},
		}
	}

	valid := []string{
		"",
		"127.0.0.1:1080",
		"socks5://127.0.0.1:1080",
		"socks5h://user:pass@127.0.0.1:1080",
	}
	for _, p := range valid {
		if err := base(p).Validate(); err != nil {
			t.Fatalf("expected valid socks5_proxy %q, got %v", p, err)
		}
	}

	invalid := []string{
		"127.0.0.1",             // missing port
		"http://127.0.0.1:1080", // unsupported scheme
		"socks5://",             // missing host
		"socks5://127.0.0.1",    // missing port in url host
	}
	for _, p := range invalid {
		if err := base(p).Validate(); err == nil {
			t.Fatalf("expected invalid socks5_proxy %q to fail", p)
		}
	}
}

func TestHttpTunUploadSizeAndTimeouts(t *testing.T) {
	server := HttpTunServerConfig{Listen: "127.0.0.1:1", TunnelPath: "/t", AllowTargets: []string{"127.0.0.1:2"}, RotateInterval: "75s"}
	client := HttpTunClientEntry{Listen: "127.0.0.1:1", ServerURL: "https://example.com", TunnelPath: "/t", Target: "127.0.0.1:2", RequestTimeout: "20s"}
	for _, size := range []int{0, 64 << 10, 1 << 20, 64 << 20, -1, (64 << 10) - 1, (64 << 20) + 1} {
		server.MaxUploadSize, client.MaxUploadSize = size, size
		valid := size == 0 || size >= 64<<10 && size <= 64<<20
		if err := server.Validate(); (err == nil) != valid {
			t.Errorf("server max_upload_size=%d: %v", size, err)
		}
		if err := client.Validate(); (err == nil) != valid {
			t.Errorf("client max_upload_size=%d: %v", size, err)
		}
	}
	server.MaxUploadSize, client.MaxUploadSize = 0, 0
	server.RotateInterval, client.RequestTimeout = "0s", "-1s"
	if server.Validate() == nil || client.Validate() == nil {
		t.Fatal("expected invalid duration to fail")
	}
}

func TestHTTPTunUploadTimeout(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want time.Duration
	}{
		{"", 20 * time.Second},
		{"40ms", 40 * time.Millisecond},
		{"10m", 10 * time.Minute},
		{"0s", 0},
		{"-1s", 0},
		{"malformed", 0},
		{"10m1ns", 0},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			cfg := HttpTunServerConfig{
				Listen: "127.0.0.1:8080", TunnelPath: "/tun", AllowTargets: []string{"target"}, UploadTimeout: tc.raw,
			}
			err := cfg.Validate()
			if tc.want == 0 {
				if err == nil || !strings.Contains(err.Error(), "httptun.upload_timeout") {
					t.Fatalf("expected upload_timeout validation error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := cfg.ParseUploadTimeout(); err != nil || got != tc.want {
				t.Fatalf("timeout = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

func TestHTTPTunConnectionSharing(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  string
	}{
		{"", "session"},
		{"session", "session"},
		{"shared", "shared"},
		{"invalid", ""},
	} {
		t.Run(tc.value, func(t *testing.T) {
			entry := HttpTunClientEntry{
				Listen: "127.0.0.1:1234", ServerURL: "https://example.com",
				TunnelPath: "/tun", Target: "127.0.0.1:4321", ConnectionSharing: tc.value,
			}
			err := entry.Validate()
			if tc.want == "" {
				if err == nil || !strings.Contains(err.Error(), "connection_sharing") {
					t.Fatalf("want connection_sharing validation error, got %v", err)
				}
			} else if err != nil || entry.EffectiveConnectionSharing() != tc.want {
				t.Fatalf("want connection_sharing %q, got %q, %v", tc.want, entry.EffectiveConnectionSharing(), err)
			}
		})
	}
}
