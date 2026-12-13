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
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/proxy"
)

const (
	httpTransportUnknown int32 = iota
	httpTransportH3
	httpTransportH1

	http3RetryInitial = 30 * time.Second
	http3RetryMax     = 10 * time.Minute
)

type adaptiveHTTPTransport struct {
	h1           *http.Transport
	h1Down       *http.Transport
	h3           *http3.Transport
	probeTimeout time.Duration
	probeURL     string
	mode         atomic.Int32
	h3RetryAt    atomic.Int64
	h3Backoff    atomic.Int64
	probeMu      sync.Mutex
	retryMu      sync.Mutex
}

func newHTTPClient(cfg ClientConfig) (*http.Client, error) {
	transport := &http.Transport{
		// Keep-alive reduces connection overhead and helps with rate limiting.
		DisableCompression:  true,
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: cfg.DialTimeout,
		// Keep HTTP/2 disabled. HTTPS falls back from HTTP/3 to HTTP/1.1.
		TLSNextProto: make(map[string]func(string, *tls.Conn) http.RoundTripper),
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
	down := transport.Clone()
	// net/http may replay a GET sent on a reused socket if it loses the
	// response before headers. Down URLs contain single-use tokens.
	down.DisableKeepAlives = true
	adaptive := &adaptiveHTTPTransport{h1: transport, h1Down: down}
	if cfg.http3Enabled() && strings.TrimSpace(cfg.Socks5Proxy) == "" {
		adaptive.h3 = &http3.Transport{
			DisableCompression: true,
			QUICConfig:         &quic.Config{HandshakeIdleTimeout: cfg.DialTimeout},
		}
		adaptive.probeTimeout = cfg.DialTimeout
		adaptive.probeURL = strings.TrimRight(cfg.ServerURL, "/") + tunnelBasePath(cfg.TunnelPath) + "/open"
	}
	return &http.Client{
		Transport:     adaptive,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func (c ClientConfig) http3Enabled() bool {
	return c.EnableHTTP3 == nil || *c.EnableHTTP3
}

func (t *adaptiveHTTPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	h1 := t.h1
	if req.Method == http.MethodGet {
		h1 = t.h1Down
	}
	if t.h3 == nil || req.URL.Scheme != "https" {
		return h1.RoundTrip(req)
	}
	if t.selectTransport(req) != httpTransportH3 {
		resp, err := h1.RoundTrip(req)
		if err != nil {
			t.mode.CompareAndSwap(httpTransportH1, httpTransportUnknown)
			t.h3RetryAt.Store(0)
		}
		return resp, err
	}

	resp, err := t.h3.RoundTrip(req)
	if err != nil {
		t.fallbackToHTTP1()
	}
	return resp, err
}

func (t *adaptiveHTTPTransport) selectTransport(req *http.Request) int32 {
	mode := t.mode.Load()
	if req.URL.String() != t.probeURL || mode == httpTransportH3 {
		return mode
	}
	if mode == httpTransportH1 && time.Now().UnixNano() < t.h3RetryAt.Load() {
		return mode
	}
	return t.probeHTTP3(req)
}

func (t *adaptiveHTTPTransport) probeHTTP3(req *http.Request) int32 {
	t.probeMu.Lock()
	defer t.probeMu.Unlock()
	mode := t.mode.Load()
	if mode == httpTransportH3 {
		return mode
	}
	if mode == httpTransportH1 && time.Now().UnixNano() < t.h3RetryAt.Load() {
		return mode
	}

	ctx, cancel := context.WithTimeout(req.Context(), t.probeTimeout)
	defer cancel()
	probe, err := http.NewRequestWithContext(ctx, http.MethodHead, t.probeURL, nil)
	if err != nil {
		return httpTransportH1
	}

	resp, err := t.h3.RoundTrip(probe)
	if err != nil {
		t.fallbackToHTTP1()
		return httpTransportH1
	}
	_ = resp.Body.Close()
	t.h3Backoff.Store(0)
	t.h3RetryAt.Store(0)
	t.mode.Store(httpTransportH3)
	return httpTransportH3
}

func (t *adaptiveHTTPTransport) fallbackToHTTP1() {
	t.retryMu.Lock()
	defer t.retryMu.Unlock()
	now := time.Now()
	if t.mode.Swap(httpTransportH1) == httpTransportH1 && now.UnixNano() < t.h3RetryAt.Load() {
		return
	}
	backoff := time.Duration(t.h3Backoff.Load())
	if backoff <= 0 {
		backoff = http3RetryInitial
	} else {
		backoff *= 2
		if backoff > http3RetryMax {
			backoff = http3RetryMax
		}
	}
	t.h3Backoff.Store(int64(backoff))
	t.h3RetryAt.Store(now.Add(backoff).UnixNano())
}

func (t *adaptiveHTTPTransport) CloseIdleConnections() {
	t.h1.CloseIdleConnections()
	t.h1Down.CloseIdleConnections()
	if t.h3 != nil {
		t.h3.CloseIdleConnections()
	}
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
