package config

import (
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func baseValidateConfig() *Config {
	return &Config{
		P2P: P2PConfig{
			CAFiles:      []string{"ca.crt"},
			NodeCertFile: "node.crt",
			NodeKeyFile:  "node.key",
			ListenAddrs:  []string{"/ip4/0.0.0.0/tcp/4101"},
		},
	}
}

func TestValidateAllowsWebsocketHTTPPath(t *testing.T) {
	cfg := baseValidateConfig()
	cfg.P2P.ListenAddrs = []string{"/ip4/0.0.0.0/tcp/4101/ws/http-path/my%2Fpath"}
	cfg.P2P.ExternalAddrs = []string{"/dns4/example.com/tcp/443/tls/ws/http-path/pnet"}
	cfg.P2P.BootAddrs = []string{"/ip4/127.0.0.1/tcp/4101/ws/http-path/pnet/p2p/12D3KooWPEER"}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() returned error for websocket http-path addrs: %v", err)
	}
}

func TestValidateRejectsHTTPPathWithoutWebsocket(t *testing.T) {
	tests := []struct {
		name  string
		patch func(*Config)
		want  string
	}{
		{
			name: "boot addr",
			patch: func(cfg *Config) {
				cfg.P2P.BootAddrs = []string{"/ip4/127.0.0.1/tcp/4101/http-path/pnet/p2p/12D3KooWPEER"}
			},
			want: "boot_addr",
		},
		{
			name: "listen addr",
			patch: func(cfg *Config) {
				cfg.P2P.ListenAddrs = []string{"/ip4/0.0.0.0/tcp/4101/http-path/pnet"}
			},
			want: "listen_addr",
		},
		{
			name: "external addr",
			patch: func(cfg *Config) {
				cfg.P2P.ExternalAddrs = []string{"/dns4/example.com/tcp/443/http-path/pnet"}
			},
			want: "external_addr",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseValidateConfig()
			tt.patch(cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatal("Validate() returned nil, want error")
			}
			if !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), "http-path requires") {
				t.Fatalf("Validate() error = %q, want field %q and http-path requirement", err, tt.want)
			}
		})
	}
}

func TestValidateRejectsInvalidFtun(t *testing.T) {
	tests := []struct {
		name string
		ftun []FtunConfig
	}{
		{name: "empty listen", ftun: []FtunConfig{{Target: "localhost:80"}}},
		{name: "empty target", ftun: []FtunConfig{{Listen: "127.0.0.1:0"}}},
		{name: "missing slash", ftun: []FtunConfig{{Listen: "127.0.0.1:0", Target: "$peer.resource"}}},
		{name: "empty peer", ftun: []FtunConfig{{Listen: "127.0.0.1:0", Target: "$/resource"}}},
		{name: "empty resource", ftun: []FtunConfig{{Listen: "127.0.0.1:0", Target: "$peer/"}}},
		{name: "duplicate listen", ftun: []FtunConfig{{Listen: "127.0.0.1:1", Target: "localhost:1"}, {Listen: "127.0.0.1:1", Target: "localhost:2"}}},
		{name: "listen whitespace", ftun: []FtunConfig{{Listen: " 127.0.0.1:1", Target: "localhost:1"}}},
		{name: "target whitespace", ftun: []FtunConfig{{Listen: "127.0.0.1:1", Target: " $peer/resource"}}},
		{name: "socks5 whitespace", ftun: []FtunConfig{{Listen: "127.0.0.1:1", Target: "localhost:1", Socks5Proxy: " proxy:1080"}}},
		{name: "udp listen missing port", ftun: []FtunConfig{{Listen: "udp://127.0.0.1", Target: "127.0.0.1:53"}}},
		{name: "udp p2p target", ftun: []FtunConfig{{Listen: "udp://127.0.0.1:5353", Target: "$peer/dns"}}},
		{name: "udp virt target", ftun: []FtunConfig{{Listen: "udp://127.0.0.1:5353", Target: "@dns"}}},
		{name: "udp target missing port", ftun: []FtunConfig{{Listen: "udp://127.0.0.1:5353", Target: "127.0.0.1"}}},
		{name: "udp listen empty port", ftun: []FtunConfig{{Listen: "udp://127.0.0.1:", Target: "127.0.0.1:53"}}},
		{name: "udp listen invalid port", ftun: []FtunConfig{{Listen: "udp://127.0.0.1:70000", Target: "127.0.0.1:53"}}},
		{name: "udp target empty host", ftun: []FtunConfig{{Listen: "udp://127.0.0.1:5353", Target: ":53"}}},
		{name: "udp target zero port", ftun: []FtunConfig{{Listen: "udp://127.0.0.1:5353", Target: "127.0.0.1:0"}}},
		{name: "udp target pnet domain", ftun: []FtunConfig{{Listen: "udp://127.0.0.1:5353", Target: "peer.dns.pnet:53"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseValidateConfig()
			cfg.Ftun = tt.ftun
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate() returned nil, want ftun error")
			}
		})
	}
}

func TestValidateAcceptsFtunUDP(t *testing.T) {
	cfg := baseValidateConfig()
	cfg.Ftun = []FtunConfig{
		{Listen: "udp://127.0.0.1:5353", Target: "1.1.1.1:53"},
		{Listen: "udp://127.0.0.1:5354", Target: "127.0.0.1:53", Socks5Proxy: "$exit/socks"},
		{Listen: "udp://:5355", Target: "[::1]:53"},
		{Listen: "udp://127.0.0.1:5356", Target: "host.pnet:53"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() = %v, want nil for UDP ftun", err)
	}
}

func TestValidateRejectsNegativeSystemStreams(t *testing.T) {
	cfg := baseValidateConfig()
	cfg.P2P.SystemStreams = -1

	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "p2p.system_streams must be >= 0") {
		t.Fatalf("Validate() error = %v, want system_streams validation error", err)
	}
}

func TestVirtualNetworkBufferSize(t *testing.T) {
	cfg := baseValidateConfig()
	if got := cfg.VirtualNetwork.BufferSizeValue(); got != DefaultVirtualNetworkBufferSize {
		t.Fatalf("default buffer size = %d, want %d", got, DefaultVirtualNetworkBufferSize)
	}
	cfg.VirtualNetwork.BufferSize = 512 * 1024
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() rejected configured buffer: %v", err)
	}
	if got := cfg.VirtualNetwork.BufferSizeValue(); got != 512*1024 {
		t.Fatalf("configured buffer size = %d, want %d", got, 512*1024)
	}
	cfg.VirtualNetwork.BufferSize = MaxVirtualNetworkBufferSize + 1
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "virtual_network.buffer_size") {
		t.Fatalf("Validate() error = %v, want virtual network buffer error", err)
	}
}

func TestValidateSSHPasswordRequiresBcrypt(t *testing.T) {
	cfg := baseValidateConfig()
	cfg.SshService.Enabled = true
	cfg.SshService.Users = []SshAuthUserConfig{{User: "alice", Password: "d8578edf8458ce06fbc5bb76a58c5ca4"}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "bcrypt") {
		t.Fatalf("Validate() error = %v, want bcrypt validation error", err)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SshService.Users[0].Password = string(hash)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() rejected bcrypt password: %v", err)
	}
}

func TestSocksProxyAuthValidation(t *testing.T) {
	if err := (SocksProxyConfig{}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (SocksProxyConfig{Username: "a", Password: strings.Repeat("b", 255)}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (SocksProxyConfig{Username: strings.Repeat("a", 255), Password: " "}).Validate(); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []SocksProxyConfig{
		{Username: "alice"},
		{Password: "secret"},
		{Username: " alice", Password: "secret"},
		{Username: "alice\t", Password: "secret"},
		{Username: strings.Repeat("a", 256), Password: "secret"},
		{Username: "alice", Password: strings.Repeat("é", 128)},
	} {
		if err := cfg.Validate(); err == nil {
			t.Fatalf("Validate() accepted %+v", cfg)
		}
	}
	if err := (SocksProxyConfig{Upstream: "127.0.0.1:1080"}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (SocksProxyConfig{Upstream: "@exit", UpstreamUsername: "exit", UpstreamPassword: "secret"}).Validate(); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []SocksProxyConfig{
		{UpstreamUsername: "exit", UpstreamPassword: "secret"},
		{Upstream: "@exit", UpstreamUsername: "exit"},
		{Upstream: " @exit"},
		{Upstream: "@"},
		{Upstream: "$peer"},
		{Upstream: "not-a-port"},
	} {
		if err := cfg.Validate(); err == nil {
			t.Fatalf("Validate() accepted upstream %+v", cfg)
		}
	}
}

func TestValidateSupplementRejectsIncompleteSocksProxyCredentials(t *testing.T) {
	for _, credential := range []string{"username: alice", "password: secret"} {
		err := ValidateSupplement([]byte("socks5:\n  enabled: true\n  " + credential + "\n"))
		if err == nil || !strings.Contains(err.Error(), "socks5.username and socks5.password must both be set") {
			t.Errorf("ValidateSupplement() = %v, want incomplete SOCKS5 credential error", err)
		}
	}
}

func TestSOCKS5Listeners(t *testing.T) {
	for _, body := range []string{
		"listeners: []",
		"listen: '127.0.0.1:1080'\n  listeners: [{listen: '@a'}]",
		"listeners: [{listen: '@a'}, {listen: '@a'}]",
		"listeners: [{upstream: '@x'}]",
		"listeners: [{listen: '@a', username: alice}]",
		"listeners: [{listen: '@a', upstream: '@'}]",
	} {
		if err := ValidateSupplement([]byte("socks5:\n  enabled: true\n  " + body + "\n")); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
	if err := ValidateSupplement([]byte("socks5:\n  enabled: true\n  listeners: [{listen: '@a', upstream: '@x'}, {listen: '@b', upstream: '@y'}]\n")); err != nil {
		t.Fatal(err)
	}
}
