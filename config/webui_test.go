package config

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestWebUIConfigValidate(t *testing.T) {
	validHash, err := bcrypt.GenerateFromPassword([]byte("super-secret-pass"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("generate bcrypt: %v", err)
	}
	lowCostHash, err := bcrypt.GenerateFromPassword([]byte("super-secret-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("generate low cost bcrypt: %v", err)
	}

	tests := []struct {
		name    string
		cfg     WebUIConfig
		wantErr string
	}{
		{
			name: "disabled skips checks",
			cfg:  WebUIConfig{Enabled: false},
		},
		{
			name:    "enabled without credentials rejected",
			cfg:     WebUIConfig{Enabled: true},
			wantErr: "at least one of password_hash or token",
		},
		{
			name: "valid password_hash default listen",
			cfg: WebUIConfig{
				Enabled:      true,
				PasswordHash: string(validHash),
			},
		},
		{
			name: "valid token and custom listen tcp",
			cfg: WebUIConfig{
				Enabled:    true,
				Listen:     "127.0.0.1:9090",
				Token:      "0123456789abcdef",
				SessionTTL: "12h",
			},
		},
		{
			name: "valid virtual listen",
			cfg: WebUIConfig{
				Enabled: true,
				Listen:  "@webui",
				Token:   "0123456789abcdef",
			},
		},
		{
			name: "valid unix listen",
			cfg: WebUIConfig{
				Enabled: true,
				Listen:  "/tmp/pnet-webui.sock",
				Token:   "0123456789abcdef",
			},
		},
		{
			name: "valid unix scheme listen",
			cfg: WebUIConfig{
				Enabled: true,
				Listen:  "unix:///tmp/pnet-webui.sock",
				Token:   "0123456789abcdef",
			},
		},
		{
			name: "invalid empty virtual listen",
			cfg: WebUIConfig{
				Enabled: true,
				Listen:  "@",
				Token:   "0123456789abcdef",
			},
			wantErr: "virtual address",
		},
		{
			name: "invalid unix root slash",
			cfg: WebUIConfig{
				Enabled: true,
				Listen:  "/",
				Token:   "0123456789abcdef",
			},
			wantErr: "unix socket",
		},
		{
			name: "invalid tcp host port",
			cfg: WebUIConfig{
				Enabled: true,
				Listen:  "127.0.0.1",
				Token:   "0123456789abcdef",
			},
			wantErr: "web_ui.listen",
		},
		{
			name: "low cost bcrypt rejected",
			cfg: WebUIConfig{
				Enabled:      true,
				PasswordHash: string(lowCostHash),
			},
			wantErr: "bcrypt hash",
		},
		{
			name: "non bcrypt password rejected",
			cfg: WebUIConfig{
				Enabled:      true,
				PasswordHash: "plaintext-password",
			},
			wantErr: "bcrypt hash",
		},
		{
			name: "short token rejected",
			cfg: WebUIConfig{
				Enabled: true,
				Token:   "short-token",
			},
			wantErr: "at least 16",
		},
		{
			name: "token with leading whitespace rejected",
			cfg: WebUIConfig{
				Enabled: true,
				Token:   " 0123456789abcdef",
			},
			wantErr: "whitespace",
		},
		{
			name: "token with internal whitespace rejected",
			cfg: WebUIConfig{
				Enabled: true,
				Token:   "01234567 89abcdef",
			},
			wantErr: "whitespace",
		},
		{
			name: "invalid session_ttl rejected",
			cfg: WebUIConfig{
				Enabled:    true,
				Token:      "0123456789abcdef",
				SessionTTL: "-5m",
			},
			wantErr: "positive duration",
		},
		{
			name: "valid state_file accepted",
			cfg: WebUIConfig{
				Enabled:   true,
				Token:     "0123456789abcdef",
				StateFile: "/etc/pnet/state/webui-meta.json",
			},
		},
		{
			name: "state_file whitespace rejected",
			cfg: WebUIConfig{
				Enabled:   true,
				Token:     "0123456789abcdef",
				StateFile: " /etc/pnet/state/webui-meta.json",
			},
			wantErr: "web_ui.state_file",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}

	var defaults WebUIConfig
	if defaults.ListenValue() != DefaultWebUIListen {
		t.Fatalf("ListenValue = %q, want %q", defaults.ListenValue(), DefaultWebUIListen)
	}
	if defaults.SessionTTLValue() != DefaultWebUISessionTTL {
		t.Fatalf("SessionTTLValue = %v, want %v", defaults.SessionTTLValue(), DefaultWebUISessionTTL)
	}
	custom := WebUIConfig{SessionTTL: "45m"}
	if custom.SessionTTLValue() != 45*time.Minute {
		t.Fatalf("SessionTTLValue = %v, want 45m", custom.SessionTTLValue())
	}
}

func TestValidateSupplement(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "empty file allowed",
			yaml: "",
		},
		{
			name: "comments only allowed",
			yaml: "# node config comment\n# another line\n",
		},
		{
			name: "valid supplement without p2p cert fields",
			yaml: `
p2p:
  external_addrs:
    - /ip4/203.0.113.10/tcp/4101
  relay_peernames: [center]
resources:
  - name: web-http
    type: tcp
    target: 127.0.0.1:8080
    allowed_groups: [ops]
  - name: ssh-virt
    type: virt
    target: "@ssh"
ftun:
  - listen: 127.0.0.1:15432
    target: $db-01/pg-prod
socks5:
  enabled: true
  listen: 127.0.0.1:1080
`,
		},
		{
			name: "unknown yaml field caught strictly",
			yaml: `
resourcess:
  - name: web
`,
			wantErr: "field resourcess not found",
		},
		{
			name: "duplicate resource name rejected",
			yaml: `
resources:
  - name: app
    type: tcp
    target: 127.0.0.1:8080
  - name: app
    type: unix
    target: /tmp/app.sock
`,
			wantErr: "duplicate resource name",
		},
		{
			name: "invalid resource type rejected",
			yaml: `
resources:
  - name: app
    type: udp
    target: 127.0.0.1:8080
`,
			wantErr: "type must be one of tcp, unix, virt",
		},
		{
			name: "invalid ftun target rejected",
			yaml: `
ftun:
  - listen: 127.0.0.1:8080
    target: $db-only
`,
			wantErr: "invalid p2p target",
		},
		{
			name: "invalid vpn default route rejected",
			yaml: `
vpn:
  enabled: true
  role: client
  gateway_peername: gw-sh
  address: 10.88.0.10/32
  routes:
    - 0.0.0.0/0
`,
			wantErr: "allow_default_route",
		},
		{
			name: "invalid external multiaddr rejected",
			yaml: `
p2p:
  external_addrs:
    - not-a-multiaddr
`,
			wantErr: "invalid multiaddr",
		},
		{
			name: "multi-document yaml rejected",
			yaml: `
socks5:
  enabled: true
---
http_proxy:
  enabled: true
`,
			wantErr: "multi-document YAML",
		},
		{
			name: "reverse_proxy invalid host regex rejected",
			yaml: `
reverse_proxy:
  enabled: true
  routes:
    "~[invalid":
      - path: "^/"
        backends: ["127.0.0.1:8080"]
`,
			wantErr: "invalid host regex",
		},
		{
			name: "reverse_proxy invalid path regex rejected",
			yaml: `
reverse_proxy:
  enabled: true
  routes:
    "*":
      - path: "[unclosed"
        backends: ["127.0.0.1:8080"]
`,
			wantErr: "invalid path regex",
		},
		{
			name: "reverse_proxy empty backends rejected",
			yaml: `
reverse_proxy:
  enabled: true
  routes:
    "*":
      - path: "^/"
        backends: []
`,
			wantErr: "backends must not be empty",
		},
		{
			name: "reverse_proxy tls_insecure_skip_verify and tls_cert conflict rejected",
			yaml: `
reverse_proxy:
  enabled: true
  routes:
    "*":
      - path: "^/"
        backends: ["127.0.0.1:8443"]
        tls_backend: true
        tls_insecure_skip_verify: true
        tls_cert: /etc/pnet/ca.crt
`,
			wantErr: "mutually exclusive",
		},
		{
			name: "sni_proxy empty backend rejected",
			yaml: `
sni_proxy:
  enabled: true
  routes:
    - sni: app.example.com
      backend: ""
`,
			wantErr: "backend is required",
		},
		{
			name: "sni_proxy plain_backend and tls_bridge conflict rejected",
			yaml: `
sni_proxy:
  enabled: true
  routes:
    - sni: app.example.com
      backend: 127.0.0.1:8443
      plain_backend: true
      tls_bridge: true
`,
			wantErr: "mutually exclusive",
		},
		{
			name: "ssh_service plaintext password rejected",
			yaml: `
ssh_service:
  enabled: true
  users:
    - user: ops
      password: not-a-bcrypt-hash
`,
			wantErr: "bcrypt hash",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSupplement([]byte(tc.yaml))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}
}
