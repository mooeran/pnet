package httptun

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync"
	"syscall"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

type tunnelProtocol uint8

const (
	protocolUnknown tunnelProtocol = iota
	protocolHTTP1
	protocolHTTP2
	protocolHTTP3
	protocolMixed
)

func (p tunnelProtocol) String() string {
	return [...]string{"unknown", "h1", "h2", "h3", "mixed"}[p]
}

func httpProtocol(major int) tunnelProtocol {
	switch major {
	case 1:
		return protocolHTTP1
	case 2:
		return protocolHTTP2
	case 3:
		return protocolHTTP3
	default:
		return protocolUnknown
	}
}

type observedRoute struct {
	ip       netip.Addr
	protocol tunnelProtocol
	source   string
}

func peerIP(addr net.Addr) netip.Addr {
	var ip net.IP
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	}
	p, _ := netip.AddrFromSlice(ip)
	return p.Unmap()
}

func tcpProtocol(conn net.Conn) tunnelProtocol {
	if c, ok := conn.(*tls.Conn); ok && c.ConnectionState().NegotiatedProtocol == http2.NextProtoTLS {
		return protocolHTTP2
	}
	return protocolHTTP1
}

func routeSource(ip netip.Addr, selection edgeSelection, host string) string {
	if !ip.IsValid() {
		return ""
	}
	if selection.ip == ip {
		return "preferred"
	}
	if selection.ip.IsValid() {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "literal"
	}
	return "dns"
}

type observationKey struct{}

func observationFrom(ctx context.Context) *sessionObservation {
	s, _ := ctx.Value(observationKey{}).(*sessionObservation)
	return s
}

func (s *sessionObservation) socket(route observedRoute, requested netip.Addr) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v.socket, s.v.requested = route, requested
	s.routeLocked(route)
}

func (s *sessionObservation) socketRoute() observedRoute {
	if s == nil {
		return observedRoute{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.v.socket
}

func (s *sessionObservation) routeLocked(route observedRoute) {
	previous := &s.v.route
	if route.protocol != protocolUnknown {
		switch {
		case previous.protocol == protocolUnknown:
			previous.protocol = route.protocol
		case previous.protocol != route.protocol:
			previous.protocol = protocolMixed
		}
	}
	if !route.ip.IsValid() {
		return
	}
	switch {
	case !previous.ip.IsValid():
		previous.ip, previous.source = route.ip, route.source
	case previous.ip != route.ip:
		s.v.routeMixed = true
	case previous.source != route.source:
		previous.source = ""
	}
}

func (s *sessionObservation) serverHTTP(r *http.Request, op httpOperation, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v.ended.IsZero() {
		s.routeLocked(observedRoute{protocol: httpProtocol(r.ProtoMajor)})
		if status != 0 {
			s.v.status[op] = status
		}
	}
}

type requestObservation struct {
	mu    sync.Mutex
	route observedRoute
}

func (c *clientRequests) traceRequest(ctx context.Context) (context.Context, *requestObservation) {
	if c.observation == nil {
		return ctx, nil
	}
	req := new(requestObservation)
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(ci httptrace.GotConnInfo) {
		addr := ci.Conn.RemoteAddr()
		ip, protocol := peerIP(addr), tcpProtocol(ci.Conn)
		if _, udp := addr.(*net.UDPAddr); udp {
			protocol = protocolHTTP3
		}
		req.mu.Lock()
		req.route = observedRoute{ip: ip, protocol: protocol}
		req.mu.Unlock()
	}}), req
}

func (c *clientRequests) response(req *requestObservation, op httpOperation, resp *http.Response) observedRoute {
	if req == nil {
		return observedRoute{}
	}
	req.mu.Lock()
	route := req.route
	req.mu.Unlock()

	s := c.observation
	s.mu.Lock()
	defer s.mu.Unlock()
	socket := s.v.socket
	if c.cfg.ConnectionSharing == "session" {
		switch socket.protocol {
		case protocolHTTP2, protocolHTTP3:
			// The dedicated ClientConn has no other socket to use.
			route = socket
		case protocolHTTP1:
			if route.ip == socket.ip {
				route.source = socket.source
			} else if route.ip.IsValid() && socket.source == "dns" {
				route.source = "dns"
			}
		}
	}
	if strings.TrimSpace(c.cfg.Socks5Proxy) != "" {
		route.ip = netip.Addr{} // The actual edge is behind the SOCKS5 proxy.
	}
	if resp != nil {
		route.protocol = httpProtocol(resp.ProtoMajor)
		s.v.status[op] = resp.StatusCode
		// Shared sockets may predate this request's selection.
		if !route.ip.IsValid() {
			s.v.routeUnseen = true
		}
	}
	s.routeLocked(route)
	return route
}

// Only fixed labels leave this classifier. HTTP and TLS errors may contain
// the URL, a peer's debug text, or arbitrary response bytes.
func classifyHTTPError(err error) (endKind, string) {
	var (
		goAway    http2.GoAwayError
		h2Stream  http2.StreamError
		h2Conn    http2.ConnectionError
		h3Err     *http3.Error
		quicApp   *quic.ApplicationError
		quicConn  *quic.TransportError
		quicReset *quic.StatelessResetError
	)
	switch {
	case errors.Is(err, errInvalidFrame), errors.Is(err, errExtraBody):
		return endProtocol, "invalid_frame"
	case errors.As(err, &goAway):
		if goAway.ErrCode == http2.ErrCodeNo {
			return endGoAway, "h2_no_error"
		}
		return endTransport, "h2_goaway_error"
	case errors.As(err, &h2Stream):
		return endTransport, "h2_stream_error"
	case errors.As(err, &h2Conn):
		return endTransport, "h2_connection_error"
	case errors.As(err, &h3Err):
		return endTransport, "h3_stream_or_application_error"
	case errors.As(err, &quicApp):
		return endTransport, "quic_application_close"
	case errors.As(err, &quicReset):
		return endTransport, "quic_stateless_reset"
	case errors.As(err, &quicConn):
		if quicConn.Remote && quicConn.ErrorCode > quic.NoError && quicConn.ErrorCode < 0x100 {
			return endTransport, "quic_remote_transport_error"
		}
		return endTransport, "quic_connection_error"
	case errors.Is(err, context.Canceled):
		return endCanceled, "canceled"
	}
	reason := ioReason(err)
	if reason == "timeout" {
		return endTimeout, reason
	}
	return endTransport, reason
}

func ioReason(err error) string {
	var (
		netErr   net.Error
		dnsErr   *net.DNSError
		certErr  *tls.CertificateVerificationError
		hostname x509.HostnameError
	)
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &certErr), errors.As(err, &hostname):
		return "certificate"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNRESET):
		return "tcp_reset"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "truncated"
	case errors.Is(err, io.EOF):
		return "unexpected_eof"
	case errors.Is(err, net.ErrClosed):
		return "closed"
	case errors.As(err, &dnsErr):
		return "dns"
	default:
		return "io_error"
	}
}

func (s *sessionObservation) httpFailure(owner context.Context, stage string, err error, route observedRoute) {
	if s != nil && owner.Err() == nil {
		kind, reason := classifyHTTPError(err)
		s.first(sessionCause{stage: stage, kind: kind, reason: reason, route: route})
	}
}

func (s *sessionObservation) failure(owner context.Context, stage string, kind endKind, reason string) {
	if owner.Err() == nil {
		s.first(sessionCause{stage: stage, kind: kind, reason: reason})
	}
}
