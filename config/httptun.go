package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const DefaultHTTPTunStatsInterval = 5 * time.Minute

func (c HttpTunSessionStats) ParseInterval() (time.Duration, error) {
	interval, err := ParseHTTPTunDuration(c.Interval, DefaultHTTPTunStatsInterval)
	if err != nil {
		return 0, fmt.Errorf("session_stats.interval must be a positive duration")
	}
	return interval, nil
}

func ValidateHTTPTunEdgeFeedback(mode string) error {
	switch mode {
	case "", "off", "observe", "enforce":
		return nil
	default:
		return fmt.Errorf("edge_feedback must be off, observe or enforce")
	}
}

func (c HttpTunConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	hasServer := c.Server.Enabled
	hasClients := len(c.Clients) > 0
	if !hasServer && !hasClients {
		return fmt.Errorf("httptun.enabled=true requires server.enabled=true or at least one clients entry")
	}
	if hasServer {
		if err := c.Server.Validate(); err != nil {
			return err
		}
	}
	for i, client := range c.Clients {
		if err := validateHTTPTunListen(fmt.Sprintf("httptun.clients[%d].listen", i), client.Listen); err != nil {
			return err
		}
		if err := client.validateOptions(); err != nil {
			return fmt.Errorf("httptun.clients[%d]: %w", i, err)
		}
	}
	return nil
}

func (c HttpTunServerConfig) Validate() error {
	if err := validateHTTPTunListen("httptun.server.listen", c.Listen); err != nil {
		return err
	}
	if strings.TrimSpace(c.TunnelPath) == "" {
		return fmt.Errorf("httptun.tunnel_path is required for server role")
	}
	if err := validateProxyPass(c.ProxyPass); err != nil {
		return fmt.Errorf("httptun.proxypass: %w", err)
	}
	if len(c.AllowTargets) == 0 {
		return fmt.Errorf("httptun.allow_targets is required for server role")
	}
	if c.MaxFrameSize < 0 || c.MaxFrameSize > 64<<20 {
		return fmt.Errorf("httptun.max_frame_size must be between 0 and 64 MiB")
	}
	if c.MaxUploadSize != 0 && (c.MaxUploadSize < 64<<10 || c.MaxUploadSize > 64<<20) {
		return fmt.Errorf("httptun.max_upload_size must be between 64 KiB and 64 MiB")
	}
	if c.MaxSessions < 0 {
		return fmt.Errorf("httptun.max_sessions must be >= 0")
	}
	if _, err := ParseHTTPTunDuration(c.SessionIdleTimeout, 180*time.Second); err != nil {
		return fmt.Errorf("httptun.session_idle_timeout: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.DialTimeout, 8*time.Second); err != nil {
		return fmt.Errorf("httptun.dial_timeout: %w", err)
	}
	if _, err := c.ParseUploadTimeout(); err != nil {
		return fmt.Errorf("httptun.upload_timeout: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.RotateInterval, 75*time.Second); err != nil {
		return fmt.Errorf("httptun.rotate_interval: %w", err)
	}
	if _, err := c.SessionStats.ParseInterval(); err != nil {
		return fmt.Errorf("httptun.%w", err)
	}
	return nil
}

func (c HttpTunServerConfig) ParseUploadTimeout() (time.Duration, error) {
	timeout, err := ParseHTTPTunDuration(c.UploadTimeout, 20*time.Second)
	if err == nil && timeout > 10*time.Minute {
		return 0, fmt.Errorf("must be <= 10m")
	}
	return timeout, err
}

func (c HttpTunClientEntry) Validate() error {
	if err := validateHTTPTunListen("httptun.listen", c.Listen); err != nil {
		return err
	}
	return c.validateOptions()
}

func (c HttpTunClientEntry) validateOptions() error {
	switch c.EffectiveConnectionSharing() {
	case "session", "shared":
	default:
		return fmt.Errorf("httptun.connection_sharing must be session or shared")
	}
	if strings.TrimSpace(c.ServerURL) == "" {
		return fmt.Errorf("httptun.server_url is required for client role")
	}
	if err := validateHTTPTunServerURL(c.ServerURL); err != nil {
		return fmt.Errorf("httptun.server_url: %w", err)
	}
	if err := ValidateHTTPTunEdge(c.ServerURL, c.Socks5Proxy, c.EdgePrefer, c.EdgeIPs); err != nil {
		return fmt.Errorf("httptun.%w", err)
	}
	if err := ValidateHTTPTunEdgeFeedback(c.EdgeFeedback); err != nil {
		return fmt.Errorf("httptun.%w", err)
	}
	if _, err := c.SessionStats.ParseInterval(); err != nil {
		return fmt.Errorf("httptun.%w", err)
	}
	if strings.TrimSpace(c.TunnelPath) == "" {
		return fmt.Errorf("httptun.tunnel_path is required for client role")
	}
	if strings.TrimSpace(c.Target) == "" {
		return fmt.Errorf("httptun.target is required for client role")
	}
	if c.MaxFrameSize < 0 || c.MaxFrameSize > 64<<20 {
		return fmt.Errorf("httptun.max_frame_size must be between 0 and 64 MiB")
	}
	if c.MaxUploadSize != 0 && (c.MaxUploadSize < 64<<10 || c.MaxUploadSize > 64<<20) {
		return fmt.Errorf("httptun.max_upload_size must be between 64 KiB and 64 MiB")
	}
	if err := validateSocks5Proxy(c.Socks5Proxy); err != nil {
		return fmt.Errorf("httptun.socks5_proxy: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.DialTimeout, 8*time.Second); err != nil {
		return fmt.Errorf("httptun.dial_timeout: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.RequestTimeout, 20*time.Second); err != nil {
		return fmt.Errorf("httptun.request_timeout: %w", err)
	}
	return nil
}

func validateHTTPTunListen(field, addr string) error {
	if strings.TrimSpace(addr) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if strings.TrimSpace(addr) != addr {
		return fmt.Errorf("%s must not have leading or trailing whitespace", field)
	}
	// An empty TCP port is equivalent to port 0 for net.Listen.
	return validateListenAddress(field, addr, false)
}

// ValidateHTTPTunEdge checks the settings shared by YAML and direct clients.
func ValidateHTTPTunEdge(serverURL, socks5Proxy string, enabled bool, ips []string) error {
	if !enabled {
		if len(ips) != 0 {
			return fmt.Errorf("edge_ips requires edge_prefer")
		}
		return nil
	}
	if strings.TrimSpace(socks5Proxy) != "" {
		return fmt.Errorf("edge_prefer cannot be used with socks5_proxy")
	}
	u, err := url.Parse(serverURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" ||
		strings.HasPrefix(u.Host, "[") || net.ParseIP(strings.TrimSuffix(u.Hostname(), ".")) != nil {
		return fmt.Errorf("edge_prefer requires an https server_url with a domain name")
	}
	if len(ips) > 8 {
		return fmt.Errorf("edge_ips must contain at most 8 IPv4 addresses")
	}
	for _, raw := range ips {
		if ip, err := netip.ParseAddr(raw); err != nil || !ip.Is4() {
			return fmt.Errorf("edge_ips: %q is not an IPv4 address", raw)
		}
	}
	return nil
}

func validateHTTPTunServerURL(raw string) error {
	if raw != strings.TrimSpace(raw) {
		return fmt.Errorf("must not have leading or trailing whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q (want http/https)", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("host is required")
	}
	if u.User != nil {
		return fmt.Errorf("userinfo is not allowed; use auth_token")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return fmt.Errorf("query parameters are not allowed")
	}
	if u.Fragment != "" {
		return fmt.Errorf("fragments are not allowed")
	}
	return nil
}

// validateSocks5Proxy accepts an empty value, a "host:port" address, or a URL
// of the form "socks5://[user:pass@]host:port".
func validateSocks5Proxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if !strings.Contains(raw, "://") {
		if _, _, err := net.SplitHostPort(raw); err != nil {
			return fmt.Errorf("invalid host:port %q: %w", raw, err)
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid url %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
	default:
		return fmt.Errorf("unsupported scheme %q (want socks5)", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("url %q missing host", raw)
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return fmt.Errorf("invalid host:port %q: %w", u.Host, err)
	}
	return nil
}

func ParseHTTPTunDuration(raw string, defaultVal time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultVal, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("must be > 0")
	}
	return d, nil
}

func validateProxyPass(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid url %q: %w", raw, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported scheme %q (want http/https)", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("url %q missing host", raw)
	}
	if u.User != nil {
		return fmt.Errorf("userinfo is not allowed")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("query parameters and fragments are not allowed")
	}
	return nil
}
