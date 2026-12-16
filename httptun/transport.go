package httptun

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"pnet/config"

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
	edge         *edgePreference
	feedback     *edgeFeedback
	socks5       bool

	h3IdleMu    sync.Mutex
	h3Active    int
	h3CloseIdle bool

	mu        sync.Mutex
	useH3     bool
	probing   bool
	h3RetryAt time.Time
	h3Backoff time.Duration
}

func newHTTPClient(cfg ClientConfig) (*http.Client, error) {
	if err := config.ValidateHTTPTunEdge(cfg.ServerURL, cfg.Socks5Proxy, cfg.EdgePrefer, cfg.EdgeIPs); err != nil {
		return nil, err
	}
	if err := config.ValidateHTTPTunEdgeFeedback(cfg.EdgeFeedback); err != nil {
		return nil, err
	}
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
		socks5: strings.TrimSpace(cfg.Socks5Proxy) != "",
	}
	if cfg.EdgePrefer {
		server, err := url.Parse(cfg.ServerURL)
		if err != nil {
			return nil, err
		}
		host, addr := sessionAddress(server)
		adaptive.edge = &edgePreference{
			host: host, address: addr, openURL: strings.TrimRight(cfg.ServerURL, "/") + tunnelBasePath(cfg.TunnelPath) + "/open",
			ranges: &cloudflareEdgeRanges, cooldown: make(map[netip.Addr]time.Time), wake: make(chan uint64, 1),
			onChange: func() {
				adaptive.retryHTTP3OnTCPFailure(true)
				adaptive.CloseIdleConnections()
			},
		}
		for _, ip := range cfg.EdgeIPs {
			adaptive.edge.fixed = append(adaptive.edge.fixed, netip.MustParseAddr(ip))
		}
		for _, tcp := range []*http.Transport{transport, down} {
			tcp.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				tlsCfg := tcp.TLSClientConfig.Clone()
				if tlsCfg.ServerName == "" {
					tlsCfg.ServerName, _, _ = net.SplitHostPort(addr)
				}
				conn, _, _, _, err := adaptive.dialTCP(ctx, network, addr, true, tlsCfg, adaptive.edge.sharedSelection(ctx), true)
				return conn, err
			}
		}
	}
	if cfg.http3Enabled() && strings.TrimSpace(cfg.Socks5Proxy) == "" && strings.HasPrefix(cfg.ServerURL, "https://") {
		h3 := &http3.Transport{
			DisableCompression: true,
			QUICConfig: &quic.Config{
				HandshakeIdleTimeout: cfg.DialTimeout,
				KeepAlivePeriod:      15 * time.Second,
				MaxIdleTimeout:       30 * time.Second,
			},
		}
		if adaptive.edge != nil {
			h3.Dial = adaptive.dialSharedQUIC
		}
		adaptive.h3 = h3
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
	if t.edge != nil {
		req = withDialOwner(req)
	}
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
		resp, err := t.roundTripHTTP3(req)
		if err != nil && req.Context().Err() == nil {
			t.mu.Lock()
			t.fallbackToTCP()
			t.mu.Unlock()
		}
		return resp, err
	}
	resp, err := t.roundTripTCP(req)
	if err != nil && req.Context().Err() == nil {
		t.retryHTTP3OnTCPFailure(false)
	}
	return resp, err
}

func (t *adaptiveHTTPTransport) roundTripHTTP3(req *http.Request) (*http.Response, error) {
	if t.edge == nil {
		return t.h3.RoundTrip(req)
	}
	t.h3IdleMu.Lock()
	t.h3Active++
	t.h3IdleMu.Unlock()
	resp, err := t.h3.RoundTrip(req)
	if err != nil {
		t.releaseHTTP3()
	} else {
		// quic-go counts the request only until it returns the response headers.
		resp.Body = &activeHTTP3Body{ReadCloser: resp.Body, release: t.releaseHTTP3}
	}
	return resp, err
}

type activeHTTP3Body struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *activeHTTP3Body) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}

func (t *adaptiveHTTPTransport) releaseHTTP3() {
	t.h3IdleMu.Lock()
	defer t.h3IdleMu.Unlock()
	t.h3Active--
	if t.h3Active == 0 && t.h3CloseIdle {
		t.h3CloseIdle = false
		t.h3.CloseIdleConnections()
	}
}

func (t *adaptiveHTTPTransport) closeIdleHTTP3() {
	if t.h3 == nil {
		return
	}
	t.h3IdleMu.Lock()
	defer t.h3IdleMu.Unlock()
	if t.h3Active == 0 {
		t.h3.CloseIdleConnections()
	} else {
		t.h3CloseIdle = true
	}
}

func (t *adaptiveHTTPTransport) retryHTTP3OnTCPFailure(edgeChanged bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if edgeChanged || !t.useH3 && !t.probing {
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
		selection := t.edge.selection()
		t.probeWG.Go(func() { t.probeHTTP3(selection) })
	}
	return t.useH3
}

func (t *adaptiveHTTPTransport) probeHTTP3(selection edgeSelection) {
	ctx, cancel := context.WithTimeout(t.probeCtx, t.probeTimeout)
	defer cancel()
	if t.edge != nil {
		ctx = context.WithValue(ctx, quicEdgeKey{}, selection)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, t.probeURL, nil)
	if err == nil {
		var resp *http.Response
		resp, err = t.roundTripHTTP3(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if t.sessionMode {
			t.closeIdleHTTP3()
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.probing = false
	if t.probeCtx.Err() != nil || t.edge.selection() != selection {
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
	t.closeIdleHTTP3()
}

func (t *adaptiveHTTPTransport) stopProbe() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cancelProbe != nil {
		t.cancelProbe()
	}
	if t.edge != nil && t.edge.cancel != nil {
		t.edge.cancel()
	}
}

func (t *adaptiveHTTPTransport) startEdge(parent context.Context) {
	if t.edge != nil {
		ctx, cancel := context.WithCancel(parent)
		t.mu.Lock()
		t.edge.cancel = cancel
		t.edge.wg.Go(func() { t.edge.run(ctx, t.base.TLSClientConfig) })
		t.mu.Unlock()
	}
}

func (t *adaptiveHTTPTransport) Close() {
	t.closeOnce.Do(func() {
		t.stopProbe()
		t.probeWG.Wait()
		if t.edge != nil {
			t.edge.wg.Wait()
		}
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
