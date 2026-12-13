package httptun

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.org/x/net/idna"
	"golang.org/x/net/proxy"
)

const (
	http3RetryInitial    = 30 * time.Second
	http3RetryMax        = 10 * time.Minute
	http2ReadIdleTimeout = 15 * time.Second
	http2PingTimeout     = 5 * time.Second
)

type http3Transport interface {
	http.RoundTripper
	CloseIdleConnections()
	Close() error
}

type adaptiveHTTPTransport struct {
	base         *http.Transport
	down         *http.Transport
	h2           *http2.Transport
	h3           http3Transport
	probeTimeout time.Duration
	probeURL     string
	probeCtx     context.Context
	cancelProbe  context.CancelFunc
	probeWG      sync.WaitGroup
	closeOnce    sync.Once
	sessionMode  bool
	sessionQUIC  *quic.Transport

	mu        sync.Mutex
	useH3     bool
	probing   bool
	h3RetryAt time.Time
	h3Backoff time.Duration
}

func newHTTPClient(cfg ClientConfig) (*http.Client, error) {
	transport := &http.Transport{
		DisableCompression:  true,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: cfg.DialTimeout,
	}
	if strings.TrimSpace(cfg.Socks5Proxy) != "" {
		dialContext, err := socks5DialContext(cfg.Socks5Proxy, cfg.DialTimeout)
		if err != nil {
			return nil, err
		}
		transport.DialContext = dialContext
	} else {
		transport.DialContext = (&net.Dialer{Timeout: cfg.DialTimeout}).DialContext
	}
	h2, err := http2.ConfigureTransports(transport)
	if err != nil {
		return nil, err
	}
	h2.ReadIdleTimeout = http2ReadIdleTimeout
	h2.PingTimeout = http2PingTimeout
	down := transport.Clone()
	// A fresh HTTP/1 socket prevents net/http from replaying a token-bearing
	// GET. If ALPN selects h2, the upgrade callback feeds the shared pool,
	// whose keep-alive policy belongs to transport, not down.
	down.DisableKeepAlives = true
	upgrade := down.TLSNextProto[http2.NextProtoTLS]
	down.TLSNextProto[http2.NextProtoTLS] = func(authority string, conn *tls.Conn) http.RoundTripper {
		rt := upgrade(authority, conn)
		if rt != h2 {
			return rt
		}
		return h2Download{h2.ConnPool}
	}

	adaptive := &adaptiveHTTPTransport{
		base: transport, down: down, h2: h2, sessionMode: cfg.ConnectionSharing == "session",
	}
	if cfg.http3Enabled() && strings.TrimSpace(cfg.Socks5Proxy) == "" && strings.HasPrefix(cfg.ServerURL, "https://") {
		adaptive.h3 = &http3.Transport{
			DisableCompression: true,
			QUICConfig: &quic.Config{
				HandshakeIdleTimeout: cfg.DialTimeout,
				KeepAlivePeriod:      15 * time.Second,
				MaxIdleTimeout:       30 * time.Second,
			},
		}
		adaptive.probeTimeout = cfg.DialTimeout
		adaptive.probeURL = strings.TrimRight(cfg.ServerURL, "/") + tunnelBasePath(cfg.TunnelPath) + "/open"
		adaptive.probeCtx, adaptive.cancelProbe = context.WithCancel(context.Background())
	}
	return tunnelHTTPClient(adaptive), nil
}

func tunnelHTTPClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c ClientConfig) http3Enabled() bool {
	return c.EnableHTTP3 == nil || *c.EnableHTTP3
}

// Use a single h2 stream attempt for a down token, bypassing the HTTP/2
// transport's retry loop. A pool miss occurs before any request is sent.
type h2Download struct{ pool http2.ClientConnPool }

func (h h2Download) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := h.roundTrip(req)
	if err == http2.ErrNoCachedConn {
		return nil, fmt.Errorf("negotiated HTTP/2 connection unavailable")
	}
	return resp, err
}

func (h h2Download) roundTrip(req *http.Request) (*http.Response, error) {
	host, port := req.URL.Hostname(), req.URL.Port()
	if ascii, err := idna.ToASCII(host); err == nil {
		host = ascii
	}
	if port == "" {
		port = "443"
	}
	conn, err := h.pool.GetClientConn(req, net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	return conn.RoundTrip(req)
}

func (t *adaptiveHTTPTransport) roundTripTCP(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet {
		return t.base.RoundTrip(req)
	}
	if req.URL.Scheme == "https" {
		resp, err := (h2Download{t.h2.ConnPool}).roundTrip(req)
		if err != http2.ErrNoCachedConn {
			return resp, err
		}
	}
	return t.down.RoundTrip(req)
}

func (t *adaptiveHTTPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.h3 == nil || req.URL.Scheme != "https" {
		return t.roundTripTCP(req)
	}
	useH3 := t.selectHTTP3(req)
	if useH3 {
		resp, err := t.h3.RoundTrip(req)
		if err != nil && req.Context().Err() == nil {
			t.mu.Lock()
			t.fallbackToTCP()
			t.mu.Unlock()
		}
		return resp, err
	}
	resp, err := t.roundTripTCP(req)
	if err != nil && req.Context().Err() == nil {
		t.retryHTTP3OnTCPFailure()
	}
	return resp, err
}

func (t *adaptiveHTTPTransport) retryHTTP3OnTCPFailure() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.useH3 && !t.probing {
		t.h3RetryAt = time.Time{}
	}
}

func (t *adaptiveHTTPTransport) selectHTTP3(req *http.Request) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.useH3 && !t.probing && !time.Now().Before(t.h3RetryAt) &&
		req.Method == http.MethodPost && req.URL.String() == t.probeURL &&
		req.Context().Err() == nil && t.probeCtx.Err() == nil {
		t.probing = true
		t.probeWG.Go(t.probeHTTP3)
	}
	return t.useH3
}

func (t *adaptiveHTTPTransport) probeHTTP3() {
	ctx, cancel := context.WithTimeout(t.probeCtx, t.probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, t.probeURL, nil)
	if err == nil {
		var resp *http.Response
		resp, err = t.h3.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if t.sessionMode {
			t.h3.CloseIdleConnections()
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.probing = false
	if t.probeCtx.Err() != nil {
		return
	}
	if err != nil {
		t.fallbackToTCP()
		return
	}
	t.h3Backoff = 0
	t.h3RetryAt = time.Time{}
	t.useH3 = true
}

// fallbackToTCP requires mu.
func (t *adaptiveHTTPTransport) fallbackToTCP() {
	now := time.Now()
	if !t.useH3 && now.Before(t.h3RetryAt) {
		return
	}
	t.useH3 = false
	if t.h3Backoff == 0 {
		t.h3Backoff = http3RetryInitial
	} else {
		t.h3Backoff = min(t.h3Backoff*2, http3RetryMax)
	}
	t.h3RetryAt = now.Add(t.h3Backoff)
}

func (t *adaptiveHTTPTransport) CloseIdleConnections() {
	t.base.CloseIdleConnections()
	t.down.CloseIdleConnections()
	t.h2.CloseIdleConnections()
	if t.h3 != nil {
		t.h3.CloseIdleConnections()
	}
}

func (t *adaptiveHTTPTransport) stopProbe() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cancelProbe != nil {
		t.cancelProbe()
	}
}

func (t *adaptiveHTTPTransport) Close() {
	t.closeOnce.Do(func() {
		t.stopProbe()
		t.probeWG.Wait()
		t.base.CloseIdleConnections()
		t.down.CloseIdleConnections()
		t.h2.CloseIdleConnections()
		if t.h3 != nil {
			_ = t.h3.Close()
		}
		if t.sessionQUIC != nil {
			_ = t.sessionQUIC.Close()
			_ = t.sessionQUIC.Conn.Close()
		}
	})
}

// socks5DialContext builds a DialContext that connects through an upstream
// SOCKS5 proxy. raw may be a plain "host:port" address or a URL such as
// "socks5://user:pass@host:port".
func socks5DialContext(raw string, timeout time.Duration) (func(context.Context, string, string) (net.Conn, error), error) {
	addr, auth, err := parseSocks5Proxy(raw)
	if err != nil {
		return nil, err
	}

	forward := &net.Dialer{Timeout: timeout}
	dialer, err := proxy.SOCKS5("tcp", addr, auth, forward)
	if err != nil {
		return nil, fmt.Errorf("create socks5 dialer for %s: %w", addr, err)
	}

	if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
		return ctxDialer.DialContext, nil
	}
	return func(_ context.Context, network, address string) (net.Conn, error) {
		return dialer.Dial(network, address)
	}, nil
}

// parseSocks5Proxy normalizes a SOCKS5 proxy spec into its address and optional
// auth. It accepts "host:port" or "socks5://[user:pass@]host:port".
func parseSocks5Proxy(raw string) (string, *proxy.Auth, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		return raw, nil, nil
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", nil, fmt.Errorf("invalid socks5 proxy url %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
	default:
		return "", nil, fmt.Errorf("unsupported socks5 proxy scheme %q (want socks5)", u.Scheme)
	}
	if u.Host == "" {
		return "", nil, fmt.Errorf("socks5 proxy url %q missing host", raw)
	}

	var auth *proxy.Auth
	if u.User != nil {
		password, _ := u.User.Password()
		auth = &proxy.Auth{User: u.User.Username(), Password: password}
	}
	return u.Host, auth, nil
}

func validateServerURL(raw string) error {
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
		return fmt.Errorf("userinfo is not allowed; use auth token")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return fmt.Errorf("query parameters are not allowed")
	}
	if u.Fragment != "" {
		return fmt.Errorf("fragments are not allowed")
	}
	return nil
}
