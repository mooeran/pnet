package httptun

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/http3/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"golang.org/x/net/http2"
	"golang.org/x/net/idna"
)

var errSessionConnUnavailable = errors.New("session HTTP connection unavailable")

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func (t *adaptiveHTTPTransport) newSessionClient(ctx context.Context, cancel context.CancelFunc, cfg ClientConfig) (*http.Client, func(), error) {
	selection := t.edge.newSession()
	server, err := url.Parse(cfg.ServerURL)
	if err != nil {
		return nil, nil, err
	}
	if h3, ok := t.h3.(*http3.Transport); ok {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.probeURL, nil)
		if err != nil {
			return nil, nil, err
		}
		if t.selectHTTP3(req) {
			rt, closeConn, err := t.dialSessionHTTP3(ctx, cancel, server, h3, selection)
			if err == nil {
				return tunnelHTTPClient(rt), closeConn, nil
			}
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			if errors.Is(err, context.Canceled) {
				return nil, nil, err
			}
			t.mu.Lock()
			t.fallbackToTCP()
			t.mu.Unlock()
		}
	}

	rt, closeConn, err := t.dialSessionTCP(ctx, cancel, server, cfg.DialTimeout, selection)
	if err != nil {
		if t.h3 != nil && ctx.Err() == nil {
			t.retryHTTP3OnTCPFailure(false)
		}
		return nil, nil, err
	}
	return tunnelHTTPClient(rt), closeConn, nil
}

func sessionAddress(u *url.URL) (string, string) {
	host := u.Hostname()
	if ascii, err := idna.ToASCII(host); err == nil {
		host = ascii
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return host, net.JoinHostPort(host, port)
}

func (t *adaptiveHTTPTransport) dialSessionTCP(ctx context.Context, cancel context.CancelFunc, server *url.URL, timeout time.Duration, selection edgeSelection) (http.RoundTripper, func(), error) {
	host, addr := sessionAddress(server)
	dialCtx, cancelDial := context.WithTimeout(ctx, timeout)
	defer cancelDial()
	cfg := t.base.TLSClientConfig.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	cfg.NextProtos = []string{http2.NextProtoTLS, "http/1.1"}
	conn, err := t.dialTCP(context.WithValue(dialCtx, dialOwnerKey{}, ctx), "tcp", addr, server.Scheme == "https", cfg, selection)
	if err != nil {
		return nil, nil, err
	}
	if tlsConn, ok := conn.(*tls.Conn); ok && tlsConn.ConnectionState().NegotiatedProtocol == http2.NextProtoTLS {
		// NewClientConn writes the preface before returning.
		deadline, _ := dialCtx.Deadline()
		_ = conn.SetWriteDeadline(deadline)
		stop := watch(dialCtx, func() { _ = conn.Close() })
		cc, err := t.h2.NewClientConn(conn)
		stop()
		_ = conn.SetWriteDeadline(time.Time{})
		if err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		return cc, watchSessionHTTP2(ctx, cancel, cc), nil
	}
	cfg = cfg.Clone()
	cfg.NextProtos = []string{"http/1.1"}
	rt, closeConn := t.newSessionHTTP1(ctx, conn, cfg, selection)
	return rt, closeConn, nil
}

type dialOwnerKey struct{}

// net/http detaches the dial context from request cancellation so the socket
// can serve another request. Keep the original context for failure reporting.
func withDialOwner(req *http.Request) *http.Request {
	ctx := req.Context()
	return req.WithContext(context.WithValue(ctx, dialOwnerKey{}, ctx))
}

func (t *adaptiveHTTPTransport) dialTCP(ctx context.Context, network, addr string, useTLS bool, cfg *tls.Config, selection edgeSelection) (net.Conn, error) {
	addr, selection = t.edge.dialAddress(addr, selection)
	conn, err := t.base.DialContext(ctx, network, addr)
	if err == nil && useTLS {
		tlsConn := tls.Client(conn, cfg)
		tlsCtx, cancel := context.WithTimeout(ctx, t.base.TLSHandshakeTimeout)
		err = tlsConn.HandshakeContext(tlsCtx)
		cancel()
		if err != nil {
			_ = conn.Close()
			conn = nil
		} else {
			conn = tlsConn
		}
	}
	if selection.ip.IsValid() && err != nil {
		owner, ok := ctx.Value(dialOwnerKey{}).(context.Context)
		if !ok {
			owner = ctx
		}
		t.edge.failed(selection, err, owner)
	}
	return conn, err
}

// HTTP/2 can leave existing streams running after GOAWAY. Watch the connection
// state so the session also stops when both sides are waiting for data.
func watchSessionHTTP2(ctx context.Context, cancel context.CancelFunc, cc *http2.ClientConn) func() {
	watchCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			state := cc.State()
			if state.Closed || state.Closing {
				cancel()
				return
			}
			select {
			case <-watchCtx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func() {
		stop()
		_ = cc.Close()
		<-done
	}
}

func (t *adaptiveHTTPTransport) newSessionHTTP1(ctx context.Context, conn net.Conn, cfg *tls.Config, selection edgeSelection) (http.RoundTripper, func()) {
	// The control transport stays available for /close after the data paths
	// are canceled. Its pool is private to this session.
	controlCtx, stopControl := context.WithCancel(context.Background())
	var handedOff atomic.Bool
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	newTransport := func(lifetime context.Context, down bool) *http.Transport {
		dial := func(dialCtx context.Context, network, addr string, useTLS bool) (net.Conn, error) {
			// net/http may keep a speculative dial alive after its request is canceled.
			if err := lifetime.Err(); err != nil {
				return nil, err
			}
			if !down && handedOff.CompareAndSwap(false, true) {
				return conn, nil
			}
			dialCtx, cancelDial := context.WithTimeout(dialCtx, t.base.TLSHandshakeTimeout)
			stop := context.AfterFunc(lifetime, cancelDial)
			defer stop()
			defer cancelDial()
			return t.dialTCP(dialCtx, network, addr, useTLS, cfg, selection)
		}
		return &http.Transport{
			DisableCompression: true,
			DisableKeepAlives:  down,
			MaxConnsPerHost:    1,
			Protocols:          protocols,
			DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
				return dial(dialCtx, network, addr, false)
			},
			DialTLSContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
				return dial(dialCtx, network, addr, true)
			},
		}
	}
	control, down := newTransport(controlCtx, false), newTransport(ctx, true)
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if selection.ip.IsValid() {
				req = withDialOwner(req)
			}
			if req.Method == http.MethodGet {
				return down.RoundTrip(req)
			}
			return control.RoundTrip(req)
		}), func() {
			stopControl()
			control.CloseIdleConnections()
			down.CloseIdleConnections()
			_ = conn.Close() // Also closes the initial socket if /open never picked it up.
		}
}

func (t *adaptiveHTTPTransport) sessionQUICTransport() (*quic.Transport, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sessionQUIC == nil {
		socket, err := net.ListenUDP("udp", nil)
		if err != nil {
			return nil, err
		}
		t.sessionQUIC = &quic.Transport{Conn: socket}
	}
	return t.sessionQUIC, nil
}

func (t *adaptiveHTTPTransport) dialSessionHTTP3(ctx context.Context, cancel context.CancelFunc, server *url.URL, h3 *http3.Transport, selection edgeSelection) (http.RoundTripper, func(), error) {
	ctx, cancelDial := context.WithTimeout(ctx, t.probeTimeout)
	defer cancelDial()
	host, address := sessionAddress(server)
	address, _ = t.edge.dialAddress(address, selection)
	addr, err := resolveQUICAddress(ctx, address)
	if err != nil {
		return nil, nil, err
	}
	transport, err := t.sessionQUICTransport()
	if err != nil {
		return nil, nil, err
	}
	tlsConfig := &tls.Config{}
	if h3.TLSClientConfig != nil {
		tlsConfig = h3.TLSClientConfig.Clone()
	}
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = host
	}
	tlsConfig.NextProtos = []string{http3.NextProtoH3}

	dead, markDead := context.WithCancel(context.Background())
	onFailure := func() {
		markDead()
		cancel()
	}
	cfg := h3.QUICConfig.Clone()
	cfg.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
		return http3GoAwayTrace{onFailure}
	}
	conn, err := transport.Dial(ctx, addr, tlsConfig, cfg)
	if err != nil {
		markDead()
		return nil, nil, err
	}
	cc := h3.NewClientConn(conn)
	stop := watch(cc.Context(), onFailure)
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if dead.Err() != nil {
				if req.Body != nil {
					_ = req.Body.Close()
				}
				return nil, errSessionConnUnavailable
			}
			return cc.RoundTrip(req)
		}), func() {
			stop()
			_ = cc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
			markDead()
		}, nil
}

type quicEdgeKey struct{}

func (t *adaptiveHTTPTransport) dialSharedQUIC(ctx context.Context, address string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	selection, ok := ctx.Value(quicEdgeKey{}).(edgeSelection)
	if !ok {
		selection = t.edge.sharedSelection(ctx)
	}
	address, _ = t.edge.dialAddress(address, selection)
	addr, err := resolveQUICAddress(ctx, address)
	if err != nil {
		return nil, err
	}
	transport, err := t.sessionQUICTransport()
	if err != nil {
		return nil, err
	}
	return transport.DialEarly(ctx, addr, tlsCfg, cfg)
}

func resolveQUICAddress(ctx context.Context, address string) (*net.UDPAddr, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort("udp", portText)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no address for %s", host)
	}
	ip := preferredQUICIP(host, ips)
	return &net.UDPAddr{IP: ip.IP, Port: port, Zone: ip.Zone}, nil
}

// Match the HTTP/3 probe's resolver policy, including IPv6 literals.
func preferredQUICIP(host string, ips []net.IPAddr) net.IPAddr {
	wantIPv6 := strings.Contains(host, ":")
	for _, ip := range ips {
		if (ip.IP.To4() == nil) == wantIPv6 {
			return ip
		}
	}
	return ips[0]
}

// ClientConn exposes connection closure, while parsed GOAWAY frames are
// exposed through the HTTP/3 trace even when existing streams are still active.
type http3GoAwayTrace struct{ onGoAway func() }

func (t http3GoAwayTrace) SupportsSchemas(schema string) bool { return schema == qlog.EventSchema }
func (t http3GoAwayTrace) AddProducer() qlogwriter.Recorder   { return t }
func (t http3GoAwayTrace) Close() error                       { return nil }
func (t http3GoAwayTrace) RecordEvent(event qlogwriter.Event) {
	if frame, ok := event.(qlog.FrameParsed); ok {
		if _, ok := frame.Frame.Frame.(qlog.GoAwayFrame); ok {
			t.onGoAway()
		}
	}
}
