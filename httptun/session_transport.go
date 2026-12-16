package httptun

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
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
				observationFrom(ctx).httpFailure(ctx, "quic_dial", err, observedRoute{protocol: protocolHTTP3})
				return nil, nil, err
			}
			observationFrom(ctx).h3Fallback(err)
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
	dialCtx = context.WithValue(dialCtx, dialOwnerKey{}, ctx)
	cfg := t.base.TLSClientConfig.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	cfg.NextProtos = []string{http2.NextProtoTLS, "http/1.1"}
	connect := func(selection edgeSelection, want tunnelProtocol) (net.Conn, *http2.ClientConn, observedRoute, string, error) {
		conn, ip, used, stage, err := t.dialTCP(dialCtx, "tcp", addr, server.Scheme == "https", cfg, selection, want == protocolUnknown)
		route := observedRoute{ip: ip, source: routeSource(ip, used, host)}
		if err != nil {
			return nil, nil, route, stage, err
		}
		route.protocol = tcpProtocol(conn)
		if want != protocolUnknown && (route.protocol != want || route.ip != selection.ip) {
			_ = conn.Close()
			return nil, nil, route, "", errSessionConnUnavailable
		}
		if route.protocol != protocolHTTP2 {
			return conn, nil, route, "", nil
		}
		// NewClientConn writes the preface before returning.
		deadline, _ := dialCtx.Deadline()
		_ = conn.SetWriteDeadline(deadline)
		stop := watch(dialCtx, func() { _ = conn.Close() })
		cc, err := t.h2.NewClientConn(conn)
		stop()
		_ = conn.SetWriteDeadline(time.Time{})
		if err != nil {
			_ = conn.Close()
			return nil, nil, route, "h2_preface", err
		}
		return conn, cc, route, "", nil
	}
	conn, h2, route, stage, err := connect(selection, protocolUnknown)
	observation := observationFrom(ctx)
	if err != nil {
		observation.socket(route, selection.ip)
		observation.httpFailure(ctx, stage, err, route)
		return nil, nil, err
	}
	// ALPN is only known after the original handshake. Keep this working
	// connection until a preferred alternative has negotiated the same protocol.
	if dial := t.edge.beginFeedbackDial(dialCtx, selection, route.protocol); dial != nil {
		next, nextH2, nextRoute, _, err := connect(dial.selection, route.protocol)
		if err == nil {
			err = dialCtx.Err()
		}
		if t.edge.finishFeedbackDial(dial, ctx, err) {
			if h2 != nil {
				_ = h2.Close()
			} else {
				_ = conn.Close()
			}
			conn, h2, route, selection = next, nextH2, nextRoute, dial.selection
		} else if next != nil {
			_ = next.Close()
		}
	}
	observation.socket(route, selection.ip)
	if h2 != nil {
		return h2, watchSessionHTTP2(ctx, cancel, h2), nil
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

func (t *adaptiveHTTPTransport) dialTCP(ctx context.Context, network, addr string, useTLS bool, cfg *tls.Config, selection edgeSelection, reportFailure bool) (net.Conn, netip.Addr, edgeSelection, string, error) {
	addr, selection = t.edge.dialAddress(addr, selection)
	stage := "tcp_dial"
	var ip netip.Addr
	conn, err := t.base.DialContext(ctx, network, addr)
	if err == nil && !t.socks5 {
		ip = peerIP(conn.RemoteAddr())
	}
	if err == nil && useTLS {
		stage = "tls_handshake"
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
	if reportFailure && selection.ip.IsValid() && err != nil {
		owner, ok := ctx.Value(dialOwnerKey{}).(context.Context)
		if !ok {
			owner = ctx
		}
		t.edge.failed(selection, err, owner)
	}
	return conn, ip, selection, stage, err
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
				// Closing can also mean doNotReuse, single-use or a local
				// shutdown. The state alone does not identify a GOAWAY.
				kind := endConnClosing
				if state.Closed {
					kind = endConnClosed
				}
				observation := observationFrom(ctx)
				observation.closing(ctx, sessionCause{
					stage: "h2_connection", kind: kind, route: observation.socketRoute(),
				}, state.Closing, state.Closed)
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
		state := cc.State()
		observationFrom(ctx).connectionState(state.Closing, state.Closed)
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
			conn, _, _, _, err := t.dialTCP(dialCtx, network, addr, useTLS, cfg, selection, true)
			return conn, err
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

func (t *adaptiveHTTPTransport) dialSessionHTTP3(owner context.Context, cancel context.CancelFunc, server *url.URL, h3 *http3.Transport, selection edgeSelection) (http.RoundTripper, func(), error) {
	observation := observationFrom(owner)
	dialCtx, cancelDial := context.WithTimeout(owner, t.probeTimeout)
	defer cancelDial()
	host, address := sessionAddress(server)
	tlsConfig := &tls.Config{}
	if h3.TLSClientConfig != nil {
		tlsConfig = h3.TLSClientConfig.Clone()
	}
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = host
	}
	tlsConfig.NextProtos = []string{http3.NextProtoH3}

	dead, markDead := context.WithCancel(context.Background())
	onFailure := func(cause sessionCause, closed bool) {
		cause.route = observation.socketRoute()
		observation.closing(owner, cause, !closed, closed)
		markDead()
		cancel()
	}
	cfg := h3.QUICConfig.Clone()
	cfg.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
		return http3GoAwayTrace{func() {
			onFailure(sessionCause{stage: "h3_connection", kind: endGoAway, reason: "h3_goaway"}, false)
		}}
	}
	connect := func(selection edgeSelection) (*quic.Conn, observedRoute, error) {
		address, used := t.edge.dialAddress(address, selection)
		addr, err := resolveQUICAddress(dialCtx, address)
		if err != nil {
			return nil, observedRoute{}, err
		}
		transport, err := t.sessionQUICTransport()
		if err != nil {
			return nil, observedRoute{}, err
		}
		conn, err := transport.Dial(dialCtx, addr, tlsConfig, cfg)
		if err != nil {
			return nil, observedRoute{}, err
		}
		ip := peerIP(conn.RemoteAddr())
		return conn, observedRoute{ip: ip, protocol: protocolHTTP3, source: routeSource(ip, used, host)}, nil
	}
	const noError = quic.ApplicationErrorCode(http3.ErrCodeNoError)
	conn, route, err := connect(selection)
	if err != nil {
		markDead()
		return nil, nil, err
	}
	// Keep a working QUIC connection when the feedback alternative fails.
	// Only the ordinary dial can trigger the existing TCP fallback.
	if dial := t.edge.beginFeedbackDial(dialCtx, selection, protocolHTTP3); dial != nil {
		next, nextRoute, err := connect(dial.selection)
		if err == nil {
			switch {
			case nextRoute.ip != dial.selection.ip:
				err = errSessionConnUnavailable
			case next.Context().Err() != nil:
				err = context.Cause(next.Context())
			default:
				err = dialCtx.Err()
			}
		}
		if t.edge.finishFeedbackDial(dial, owner, err) {
			_ = conn.CloseWithError(noError, "")
			conn, route, selection = next, nextRoute, dial.selection
		} else if next != nil {
			_ = next.CloseWithError(noError, "")
		}
	}
	observation.socket(route, selection.ip)
	cc := h3.NewClientConn(conn)
	stop := watch(cc.Context(), func() {
		kind, reason := classifyHTTPError(context.Cause(cc.Context()))
		onFailure(sessionCause{stage: "h3_connection", kind: kind, reason: reason}, true)
	})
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
			observation.connectionState(false, cc.Context().Err() != nil)
			_ = cc.CloseWithError(noError, "")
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
