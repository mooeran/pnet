package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode"

	ma "github.com/multiformats/go-multiaddr"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

const (
	DefaultWebUIListen     = "127.0.0.1:8090"
	DefaultWebUISessionTTL = 24 * time.Hour
	MinWebUITokenLen       = 16
)

// WebUIConfig configures the embedded authenticated Web UI server.
type WebUIConfig struct {
	Enabled bool `yaml:"enabled"`
	// Listen accepts TCP host:port, Unix socket (/path or unix:///path),
	// or virtual listener (@name). Defaults to 127.0.0.1:8090.
	Listen string `yaml:"listen,omitempty"`
	// PasswordHash is a bcrypt hash (cost >= bcrypt.DefaultCost) for UI login.
	PasswordHash string `yaml:"password_hash,omitempty"`
	// Token is a static bearer/login token (length >= 16, no whitespace).
	Token string `yaml:"token,omitempty"`
	// SessionTTL controls session cookie lifetime. Defaults to 24h.
	SessionTTL string `yaml:"session_ttl,omitempty"`
	// StateFile optionally overrides where UI node metadata (e.g. display names) is persisted.
	StateFile string `yaml:"state_file,omitempty"`
}

func (c WebUIConfig) ListenValue() string {
	if s := strings.TrimSpace(c.Listen); s != "" {
		return s
	}
	return DefaultWebUIListen
}

func (c WebUIConfig) SessionTTLValue() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(c.SessionTTL)); err == nil && d > 0 {
		return d
	}
	return DefaultWebUISessionTTL
}

func (c WebUIConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if c.Listen != "" && strings.TrimSpace(c.Listen) != c.Listen {
		return fmt.Errorf("web_ui.listen must not have leading or trailing whitespace")
	}
	if err := validateWebUIListen(c.ListenValue()); err != nil {
		return err
	}
	hasPassword := strings.TrimSpace(c.PasswordHash) != ""
	hasToken := strings.TrimSpace(c.Token) != ""
	if !hasPassword && !hasToken {
		return fmt.Errorf("web_ui requires at least one of password_hash or token when enabled")
	}
	if hasPassword {
		if strings.TrimSpace(c.PasswordHash) != c.PasswordHash {
			return fmt.Errorf("web_ui.password_hash must not have leading or trailing whitespace")
		}
		cost, err := bcrypt.Cost([]byte(c.PasswordHash))
		if err != nil || cost < bcrypt.DefaultCost {
			return fmt.Errorf("web_ui.password_hash must be a valid bcrypt hash with cost >= %d", bcrypt.DefaultCost)
		}
	}
	if c.Token != "" {
		if strings.TrimSpace(c.Token) != c.Token || strings.IndexFunc(c.Token, unicode.IsSpace) != -1 {
			return fmt.Errorf("web_ui.token must not contain whitespace")
		}
		if len(c.Token) < MinWebUITokenLen {
			return fmt.Errorf("web_ui.token must be at least %d characters", MinWebUITokenLen)
		}
	}
	if strings.TrimSpace(c.SessionTTL) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(c.SessionTTL))
		if err != nil || d <= 0 {
			return fmt.Errorf("web_ui.session_ttl must be a positive duration")
		}
	}
	if c.StateFile != "" && strings.TrimSpace(c.StateFile) != c.StateFile {
		return fmt.Errorf("web_ui.state_file must not have leading or trailing whitespace")
	}
	return nil
}

func validateWebUIListen(addr string) error {
	switch {
	case strings.HasPrefix(addr, "@"):
		name := addr[1:]
		if name == "" || strings.IndexFunc(name, unicode.IsSpace) != -1 {
			return fmt.Errorf("web_ui.listen virtual address %q must have a non-empty name without whitespace", addr)
		}
		return nil
	case strings.HasPrefix(addr, "unix://"):
		path := strings.TrimPrefix(addr, "unix://")
		if strings.TrimSpace(path) == "" || path == "/" {
			return fmt.Errorf("web_ui.listen unix socket %q must have a non-empty path", addr)
		}
		return nil
	case strings.HasPrefix(addr, "/"):
		if len(addr) <= 1 || strings.TrimSpace(addr) == "/" {
			return fmt.Errorf("web_ui.listen unix socket %q must have a non-empty path", addr)
		}
		return nil
	default:
		_, port, err := net.SplitHostPort(addr)
		if err != nil || strings.TrimSpace(port) == "" {
			return fmt.Errorf("web_ui.listen must be host:port, unix socket path, or @name: %q", addr)
		}
		return nil
	}
}

// ValidateSupplement strictly validates a per-node or group template YAML file
// stored under p2p.config_dir. Unlike Config.Validate, identity files (ca_files,
// node_cert_file, node_key_file) are not required.
func ValidateSupplement(data []byte) error {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("parse yaml: %w", err)
	}
	// Reject multi-document YAML or trailing invalid documents.
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return fmt.Errorf("parse yaml: multi-document YAML is not allowed")
	} else if !errors.Is(err, io.EOF) {
		return fmt.Errorf("parse yaml: %w", err)
	}

	for idx, addr := range cfg.P2P.ExternalAddrs {
		trimmed := strings.TrimSpace(addr)
		if trimmed == "" {
			return fmt.Errorf("p2p.external_addrs[%d]: address is empty", idx)
		}
		if trimmed != addr {
			return fmt.Errorf("p2p.external_addrs[%d]: address must not have leading or trailing whitespace", idx)
		}
		if _, err := ma.NewMultiaddr(trimmed); err != nil {
			return fmt.Errorf("p2p.external_addrs[%d]: invalid multiaddr %q: %w", idx, addr, err)
		}
		if err := validateWebsocketHTTPPathAddr(addr, "external_addr"); err != nil {
			return err
		}
	}

	seenRes := make(map[string]int, len(cfg.Resources))
	for idx, res := range cfg.Resources {
		name := strings.TrimSpace(res.Name)
		if name == "" {
			return fmt.Errorf("resources[%d]: name is required", idx)
		}
		if name != res.Name {
			return fmt.Errorf("resources[%d]: name must not have leading or trailing whitespace", idx)
		}
		if prev, ok := seenRes[name]; ok {
			return fmt.Errorf("duplicate resource name %q at entries %d and %d", name, prev+1, idx+1)
		}
		seenRes[name] = idx
		switch res.Type {
		case "tcp", "unix", "virt":
		default:
			return fmt.Errorf("resources[%d] (%s): type must be one of tcp, unix, virt (got %q)", idx, name, res.Type)
		}
		target := strings.TrimSpace(res.Target)
		if target == "" {
			return fmt.Errorf("resources[%d] (%s): target is required", idx, name)
		}
		if target != res.Target {
			return fmt.Errorf("resources[%d] (%s): target must not have leading or trailing whitespace", idx, name)
		}
	}

	if err := cfg.P2P.ACL.Validate(); err != nil {
		return err
	}
	if err := validateFtun(cfg.Ftun); err != nil {
		return err
	}
	if err := cfg.Socks5.Validate(); err != nil {
		return err
	}
	if err := validateReverseProxy(cfg.Reverse); err != nil {
		return err
	}
	if err := validateSniProxy(cfg.Sni); err != nil {
		return err
	}
	if err := validateSshUsers(cfg.SshService.Users); err != nil {
		return err
	}
	if err := cfg.Vpn.Validate(); err != nil {
		return err
	}
	if err := cfg.HttpTun.Validate(); err != nil {
		return err
	}
	return nil
}

func validateReverseProxy(rp ReverseProxyConfig) error {
	for hostKey, routes := range rp.Routes {
		if strings.HasPrefix(hostKey, "~") {
			if _, err := regexp.Compile(hostKey[1:]); err != nil {
				return fmt.Errorf("reverse_proxy.routes[%q]: invalid host regex: %w", hostKey, err)
			}
		}
		for idx, route := range routes {
			if strings.TrimSpace(route.Path) == "" {
				return fmt.Errorf("reverse_proxy.routes[%q][%d]: path is required", hostKey, idx)
			}
			if _, err := regexp.Compile(route.Path); err != nil {
				return fmt.Errorf("reverse_proxy.routes[%q][%d]: invalid path regex %q: %w", hostKey, idx, route.Path, err)
			}
			if len(route.Backends) == 0 {
				return fmt.Errorf("reverse_proxy.routes[%q][%d]: backends must not be empty", hostKey, idx)
			}
			for bIdx, b := range route.Backends {
				if strings.TrimSpace(b) == "" {
					return fmt.Errorf("reverse_proxy.routes[%q][%d].backends[%d]: backend is empty", hostKey, idx, bIdx)
				}
			}
			if route.TLSInsecureSkipVerify && strings.TrimSpace(route.TlsCert) != "" {
				return fmt.Errorf("reverse_proxy.routes[%q][%d]: tls_insecure_skip_verify and tls_cert are mutually exclusive", hostKey, idx)
			}
		}
	}
	return nil
}

func validateSniProxy(sni SniProxyConfig) error {
	for idx, route := range sni.Routes {
		if strings.TrimSpace(route.SNI) == "" {
			return fmt.Errorf("sni_proxy.routes[%d]: sni is required", idx)
		}
		if strings.TrimSpace(route.Backend) == "" {
			return fmt.Errorf("sni_proxy.routes[%d]: backend is required", idx)
		}
		if route.PlainBackend && route.TLSBridge {
			return fmt.Errorf("sni_proxy.routes[%d]: plain_backend and tls_bridge are mutually exclusive", idx)
		}
	}
	return nil
}

func validateSshUsers(users []SshAuthUserConfig) error {
	for idx, user := range users {
		if strings.TrimSpace(user.Password) == "" {
			continue
		}
		cost, err := bcrypt.Cost([]byte(user.Password))
		if err != nil || cost < bcrypt.DefaultCost {
			return fmt.Errorf("ssh_service.users[%d].password must be a valid bcrypt hash with cost >= %d", idx, bcrypt.DefaultCost)
		}
	}
	return nil
}
