package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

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
		if err := client.Validate(); err != nil {
			return fmt.Errorf("httptun.clients[%d]: %w", i, err)
		}
	}
	return nil
}

func (c HttpTunServerConfig) Validate() error {
	if strings.TrimSpace(c.Listen) == "" {
		return fmt.Errorf("httptun.listen is required for server role")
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
	if c.MaxFrameSize < 0 {
		return fmt.Errorf("httptun.max_frame_size must be >= 0")
	}
	if c.MaxSessions < 0 {
		return fmt.Errorf("httptun.max_sessions must be >= 0")
	}
	if strings.TrimSpace(c.Mode) != "" {
		mode := strings.ToLower(strings.TrimSpace(c.Mode))
		if mode != "auto" && mode != "stream" && mode != "packet" {
			return fmt.Errorf("httptun.mode must be auto/stream/packet")
		}
	}
	if _, err := ParseHTTPTunDuration(c.SessionIdleTimeout, 180*time.Second); err != nil {
		return fmt.Errorf("httptun.session_idle_timeout: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.DialTimeout, 8*time.Second); err != nil {
		return fmt.Errorf("httptun.dial_timeout: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.PacketDownloadTimeout, 10*time.Second); err != nil {
		return fmt.Errorf("httptun.packet_download_timeout: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.ResumeGracePeriod, 60*time.Second); err != nil {
		return fmt.Errorf("httptun.resume_grace_period: %w", err)
	}
	if c.ResumeBufferSize < 0 {
		return fmt.Errorf("httptun.resume_buffer_size must be >= 0")
	}
	return nil
}

func (c HttpTunClientEntry) Validate() error {
	if strings.TrimSpace(c.Listen) == "" {
		return fmt.Errorf("httptun.listen is required for client role")
	}
	if strings.TrimSpace(c.ServerURL) == "" {
		return fmt.Errorf("httptun.server_url is required for client role")
	}
	if err := validateHTTPTunServerURL(c.ServerURL); err != nil {
		return fmt.Errorf("httptun.server_url: %w", err)
	}
	if strings.TrimSpace(c.TunnelPath) == "" {
		return fmt.Errorf("httptun.tunnel_path is required for client role")
	}
	if strings.TrimSpace(c.Target) == "" {
		return fmt.Errorf("httptun.target is required for client role")
	}
	if strings.TrimSpace(c.Mode) != "" {
		mode := strings.ToLower(strings.TrimSpace(c.Mode))
		if mode != "auto" && mode != "stream" && mode != "packet" {
			return fmt.Errorf("httptun.mode must be auto/stream/packet")
		}
	}
	if c.MaxFrameSize < 0 {
		return fmt.Errorf("httptun.max_frame_size must be >= 0")
	}
	if err := validateSocks5Proxy(c.Socks5Proxy); err != nil {
		return fmt.Errorf("httptun.socks5_proxy: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.DialTimeout, 8*time.Second); err != nil {
		return fmt.Errorf("httptun.dial_timeout: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.PacketPollInterval, 100*time.Millisecond); err != nil {
		return fmt.Errorf("httptun.packet_poll_interval: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.PacketPollMaxInterval, time.Second); err != nil {
		return fmt.Errorf("httptun.packet_poll_max_interval: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.RequestTimeout, 20*time.Second); err != nil {
		return fmt.Errorf("httptun.request_timeout: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.RetryWindow, 60*time.Second); err != nil {
		return fmt.Errorf("httptun.retry_window: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.RetryInitialBackoff, 300*time.Millisecond); err != nil {
		return fmt.Errorf("httptun.retry_initial_backoff: %w", err)
	}
	if _, err := ParseHTTPTunDuration(c.RetryMaxBackoff, 5*time.Second); err != nil {
		return fmt.Errorf("httptun.retry_max_backoff: %w", err)
	}
	if c.ResumeBufferSize < 0 {
		return fmt.Errorf("httptun.resume_buffer_size must be >= 0")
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
