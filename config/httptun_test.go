package config

import "testing"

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
				Name:        "db-main",
				Listen:      "127.0.0.1:15432",
				ServerURL:   "https://example.com",
				TunnelPath:  "/_tunnel/test",
				Target:      "127.0.0.1:5432",
				Mode:        "auto",
				EnableHTTP3: &enableHTTP3,
				DialTimeout: "2s",
			},
			{
				Name:        "db-replica",
				Listen:      "127.0.0.1:15433",
				ServerURL:   "https://example.com",
				TunnelPath:  "/_tunnel/test2",
				Target:      "127.0.0.1:5433",
				Mode:        "stream",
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

	cfg.Clients[0].Mode = "invalid"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid mode validation error")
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
					Name:        "db-main",
					Listen:      "127.0.0.1:15432",
					ServerURL:   "https://example.com",
					TunnelPath:  "/_tunnel/test",
					Target:      "127.0.0.1:5432",
					Mode:        "auto",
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

func TestHttpTunConfigValidateRetrySettings(t *testing.T) {
	entry := HttpTunClientEntry{Listen: "127.0.0.1:1", ServerURL: "https://example.com", TunnelPath: "/t", Target: "127.0.0.1:2", RequestTimeout: "20s", RetryWindow: "60s", RetryInitialBackoff: "300ms", RetryMaxBackoff: "5s", ResumeBufferSize: 1024}
	if err := entry.Validate(); err != nil {
		t.Fatalf("valid retry settings: %v", err)
	}
	entry.RetryWindow = "0s"
	if err := entry.Validate(); err == nil {
		t.Fatal("expected zero retry_window to fail")
	}
	entry.RetryWindow = "60s"
	entry.ResumeBufferSize = -1
	if err := entry.Validate(); err == nil {
		t.Fatal("expected negative resume_buffer_size to fail")
	}
}

func TestHttpTunServerValidateResumeGracePeriod(t *testing.T) {
	cfg := HttpTunServerConfig{Listen: "127.0.0.1:1", TunnelPath: "/t", AllowTargets: []string{"127.0.0.1:2"}, ResumeGracePeriod: "60s", ResumeBufferSize: 1024}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid resume grace: %v", err)
	}
	cfg.ResumeGracePeriod = "0s"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid resume grace")
	}
	cfg.ResumeGracePeriod = "60s"
	cfg.ResumeBufferSize = -1
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid server resume_buffer_size")
	}
}
