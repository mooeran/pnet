package service

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	ftunUDPPrefix       = "udp://"
	ftunUDPMaxSessions  = 256
	ftunUDPQueueSize    = 8
	ftunUDPIdleTimeout  = 60 * time.Second
	ftunUDPMaxDatagram  = 65535
	ftunUDPSetupTimeout = 20 * time.Second
)

func isFtunUDPListen(listen string) bool {
	return strings.HasPrefix(listen, ftunUDPPrefix)
}

func listenFtunUDP(listen string) (*net.UDPConn, error) {
	addr := strings.TrimPrefix(listen, ftunUDPPrefix)
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	network := "udp"
	if ip4 := raddr.IP.To4(); ip4 != nil {
		network = "udp4"
	} else if raddr.IP != nil && raddr.IP.To16() != nil && !raddr.IP.IsUnspecified() {
		network = "udp6"
	}
	return net.ListenUDP(network, raddr)
}

func ftunSOCKS5ProxyUsesStream(proxyAddr string) bool {
	return strings.HasPrefix(proxyAddr, "$") || strings.HasPrefix(proxyAddr, "@") || strings.HasPrefix(proxyAddr, "/") || strings.HasPrefix(proxyAddr, "unix://")
}

type ftunUDPListener struct {
	conn      *net.UDPConn
	target    string
	proxy     string
	runtime   *nodeRuntime
	dialGuard *ftunDialGuard
	sessions  map[string]*ftunUDPSession
	mu        sync.Mutex
}

type ftunUDPSession struct {
	key    string
	client *net.UDPAddr
	queue  chan []byte
	last   atomic.Int64
	cancel context.CancelFunc
}

func (s *ftunUDPSession) touch() {
	s.last.Store(time.Now().UnixNano())
}

func (s *ftunUDPSession) idleFor() time.Duration {
	return time.Since(time.Unix(0, s.last.Load()))
}

func runFtunUDPListener(ctx context.Context, conn *net.UDPConn, target, socks5Proxy string, runtime *nodeRuntime) {
	lnCtx, lnCancel := context.WithCancel(ctx)
	defer lnCancel()
	ln := &ftunUDPListener{
		conn:      conn,
		target:    target,
		proxy:     socks5Proxy,
		runtime:   runtime,
		dialGuard: newFtunDialGuard(32),
		sessions:  make(map[string]*ftunUDPSession),
	}
	go ln.reapIdle(lnCtx)
	packet := make([]byte, ftunUDPMaxDatagram)
	for {
		n, client, err := conn.ReadFromUDP(packet)
		if err != nil {
			select {
			case <-ctx.Done():
				ln.closeSessions()
				return
			default:
			}
			log.WithError(err).Warn("ftun UDP read error")
			ln.closeSessions()
			return
		}
		payload := append([]byte(nil), packet[:n]...)
		ln.dispatch(lnCtx, cloneSOCKS5UDPAddr(client), payload)
	}
}

func (ln *ftunUDPListener) dispatch(ctx context.Context, client *net.UDPAddr, payload []byte) {
	key := client.String()
	ln.mu.Lock()
	session := ln.sessions[key]
	if session == nil {
		if len(ln.sessions) >= ftunUDPMaxSessions {
			ln.mu.Unlock()
			return
		}
		sessionCtx, cancel := context.WithCancel(ctx)
		session = &ftunUDPSession{
			key:    key,
			client: client,
			queue:  make(chan []byte, ftunUDPQueueSize),
			cancel: cancel,
		}
		session.touch()
		ln.sessions[key] = session
		go ln.runSession(sessionCtx, session)
	}
	session.touch()
	ln.mu.Unlock()
	select {
	case session.queue <- payload:
	default:
	}
}

func (ln *ftunUDPListener) runSession(ctx context.Context, session *ftunUDPSession) {
	defer ln.removeSession(session)
	setupCtx, cancel := context.WithTimeout(ctx, ftunUDPSetupTimeout)
	if ln.dialGuard != nil {
		if err := ln.dialGuard.Begin(setupCtx); err != nil {
			cancel()
			return
		}
	}
	sender, err := openFtunUDPSender(setupCtx, ln.target, ln.proxy, ln.runtime, ln.conn, session.client, session.touch)
	if ln.dialGuard != nil {
		ln.dialGuard.End(err)
	}
	cancel()
	if err != nil {
		log.WithError(err).WithField("target", ln.target).Debug("ftun UDP session setup failed")
		return
	}
	defer sender.Close()
	stop := context.AfterFunc(ctx, sender.Close)
	defer stop()

	errc := make(chan error, 1)
	go func() {
		errc <- sender.ReadLoop()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case err := <-errc:
			if err != nil && ctx.Err() == nil {
				log.WithError(err).Debug("ftun UDP session closed")
			}
			return
		case payload := <-session.queue:
			session.touch()
			if err := sender.Send(payload); err != nil {
				log.WithError(err).Debug("ftun UDP send failed")
				return
			}
		}
	}
}

func (ln *ftunUDPListener) removeSession(session *ftunUDPSession) {
	session.cancel()
	ln.mu.Lock()
	if current := ln.sessions[session.key]; current == session {
		delete(ln.sessions, session.key)
	}
	ln.mu.Unlock()
}

func (ln *ftunUDPListener) reapIdle(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ln.reapOnce()
		}
	}
}

func (ln *ftunUDPListener) reapOnce() {
	ln.mu.Lock()
	var stale []*ftunUDPSession
	for key, session := range ln.sessions {
		if session.idleFor() >= ftunUDPIdleTimeout {
			delete(ln.sessions, key)
			stale = append(stale, session)
		}
	}
	ln.mu.Unlock()
	for _, session := range stale {
		session.cancel()
	}
}

func (ln *ftunUDPListener) closeSessions() {
	ln.mu.Lock()
	sessions := make([]*ftunUDPSession, 0, len(ln.sessions))
	for _, session := range ln.sessions {
		sessions = append(sessions, session)
	}
	ln.mu.Unlock()
	for _, session := range sessions {
		session.cancel()
	}
}

type ftunUDPSender interface {
	Send([]byte) error
	ReadLoop() error
	Close()
}

func openFtunUDPSender(ctx context.Context, target, socks5Proxy string, runtime *nodeRuntime, listen *net.UDPConn, client *net.UDPAddr, touch func()) (ftunUDPSender, error) {
	if runtime != nil {
		rewritten, err := runtime.rewriteHostPort(target)
		if err != nil {
			return nil, err
		}
		target = rewritten
	}
	if socks5Proxy == "" {
		return openFtunDirectUDP(ctx, target, listen, client, touch)
	}
	if ftunSOCKS5ProxyUsesStream(socks5Proxy) {
		return openFtunSOCKS5UDPOverTCP(ctx, socks5Proxy, target, runtime, listen, client, touch)
	}
	return openFtunSOCKS5UDPAssociate(ctx, socks5Proxy, target, runtime, listen, client, touch)
}

type ftunDirectUDP struct {
	conn   *net.UDPConn
	listen *net.UDPConn
	client *net.UDPAddr
	touch  func()
}

func openFtunDirectUDP(ctx context.Context, target string, listen *net.UDPConn, client *net.UDPAddr, touch func()) (*ftunDirectUDP, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", target)
	if err != nil {
		return nil, err
	}
	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("ftun UDP dial returned %T", conn)
	}
	return &ftunDirectUDP{conn: udpConn, listen: listen, client: client, touch: touch}, nil
}

func (s *ftunDirectUDP) Send(payload []byte) error {
	_, err := s.conn.Write(payload)
	return err
}

func (s *ftunDirectUDP) ReadLoop() error {
	packet := make([]byte, ftunUDPMaxDatagram)
	for {
		n, err := s.conn.Read(packet)
		if err != nil {
			return err
		}
		if s.touch != nil {
			s.touch()
		}
		if _, err := s.listen.WriteToUDP(packet[:n], s.client); err != nil {
			return err
		}
	}
}

func (s *ftunDirectUDP) Close() {
	_ = s.conn.Close()
}

type ftunSOCKS5UDPOverTCP struct {
	stream net.Conn
	target socks5Address
	listen *net.UDPConn
	client *net.UDPAddr
	touch  func()
	mu     sync.Mutex
}

func openFtunSOCKS5UDPOverTCP(ctx context.Context, proxyAddr, target string, runtime *nodeRuntime, listen *net.UDPConn, client *net.UDPAddr, touch func()) (*ftunSOCKS5UDPOverTCP, error) {
	address, err := socks5AddressFromHostPort(target)
	if err != nil {
		return nil, err
	}
	stream, err := openUpstreamUDPOverTCP(ctx, socks5Upstream{addr: proxyAddr}, runtime)
	if err != nil {
		return nil, err
	}
	return &ftunSOCKS5UDPOverTCP{stream: stream, target: address, listen: listen, client: client, touch: touch}, nil
}

func (s *ftunSOCKS5UDPOverTCP) Send(payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeSOCKS5UDPFrame(s.stream, s.target, payload)
}

func (s *ftunSOCKS5UDPOverTCP) ReadLoop() error {
	for {
		_, payload, err := readSOCKS5UDPFrame(s.stream)
		if err != nil {
			return err
		}
		if s.touch != nil {
			s.touch()
		}
		if _, err := s.listen.WriteToUDP(payload, s.client); err != nil {
			return err
		}
	}
}

func (s *ftunSOCKS5UDPOverTCP) Close() {
	_ = s.stream.Close()
}

type ftunSOCKS5UDPAssociate struct {
	control net.Conn
	relay   *net.UDPConn
	relayTo *net.UDPAddr
	target  socks5Address
	listen  *net.UDPConn
	client  *net.UDPAddr
	touch   func()
}

func openFtunSOCKS5UDPAssociate(ctx context.Context, proxyAddr, target string, runtime *nodeRuntime, listen *net.UDPConn, client *net.UDPAddr, touch func()) (*ftunSOCKS5UDPAssociate, error) {
	address, err := socks5AddressFromHostPort(target)
	if err != nil {
		return nil, err
	}
	control, err := dialRawSocks5Proxy(ctx, proxyAddr, runtime)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = control.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = control.Close() })
	err = socks5ClientNegotiate(control, socks5Auth{})
	var bind socks5Address
	if err == nil {
		bind, err = socks5ClientUDPAssociate(control)
	}
	stop()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	relayTo, err := resolveFtunSOCKS5Relay(ctx, bind, control)
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	relay, err := listenFtunSOCKS5Relay(relayTo)
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	_ = control.SetDeadline(time.Time{})
	go func() {
		var oneByte [1]byte
		_, _ = control.Read(oneByte[:])
		_ = relay.Close()
	}()
	return &ftunSOCKS5UDPAssociate{
		control: control,
		relay:   relay,
		relayTo: relayTo,
		target:  address,
		listen:  listen,
		client:  client,
		touch:   touch,
	}, nil
}

func socks5ClientUDPAssociate(conn net.Conn) (socks5Address, error) {
	encoded, err := encodeSOCKS5Address(socks5Address{atyp: socks5AtypIPv4, host: "0.0.0.0"})
	if err != nil {
		return socks5Address{}, err
	}
	request := append([]byte{socks5Version, socks5CmdUDP, 0x00}, encoded...)
	if err := writeFull(conn, request); err != nil {
		return socks5Address{}, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return socks5Address{}, err
	}
	if hdr[0] != socks5Version {
		return socks5Address{}, fmt.Errorf("bad SOCKS5 reply version")
	}
	bind, err := readSOCKS5Address(conn, hdr[3])
	if err != nil {
		return socks5Address{}, err
	}
	if hdr[1] != socks5ReplyOK {
		return socks5Address{}, fmt.Errorf("socks5 UDP ASSOCIATE failed: %d", hdr[1])
	}
	if bind.port == 0 {
		return socks5Address{}, fmt.Errorf("socks5 UDP ASSOCIATE returned port 0")
	}
	return bind, nil
}

func resolveFtunSOCKS5Relay(ctx context.Context, bind socks5Address, control net.Conn) (*net.UDPAddr, error) {
	relay := &net.UDPAddr{Port: int(bind.port)}
	if ip := net.ParseIP(bind.host); ip != nil {
		relay.IP = ip
	} else if bind.host != "" {
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", bind.host)
		if err != nil {
			return nil, fmt.Errorf("resolve socks5 UDP relay %q: %w", bind.host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve socks5 UDP relay %q: no IP addresses", bind.host)
		}
		relay.IP = ips[0]
	}
	if relay.IP == nil || relay.IP.IsUnspecified() {
		tcpAddr, ok := control.RemoteAddr().(*net.TCPAddr)
		if !ok || tcpAddr.IP == nil {
			return nil, fmt.Errorf("socks5 UDP relay address is unspecified")
		}
		relay.IP = append(net.IP(nil), tcpAddr.IP...)
		relay.Zone = tcpAddr.Zone
	}
	return relay, nil
}

func listenFtunSOCKS5Relay(relay *net.UDPAddr) (*net.UDPConn, error) {
	network := "udp4"
	ip := net.IPv4zero
	if relay.IP.To4() == nil {
		network = "udp6"
		ip = net.IPv6zero
	}
	return net.ListenUDP(network, &net.UDPAddr{IP: ip, Port: 0})
}

func encodeFtunSOCKS5UDPRequest(target socks5Address, payload []byte) ([]byte, error) {
	header, err := encodeSOCKS5Address(target)
	if err != nil {
		return nil, err
	}
	packet := make([]byte, 0, 3+len(header)+len(payload))
	packet = append(packet, 0, 0, 0)
	packet = append(packet, header...)
	if len(packet)+len(payload) > socks5UDPMaxDatagramSize {
		return nil, fmt.Errorf("SOCKS5 UDP datagram is too large")
	}
	return append(packet, payload...), nil
}

func (s *ftunSOCKS5UDPAssociate) Send(payload []byte) error {
	packet, err := encodeFtunSOCKS5UDPRequest(s.target, payload)
	if err != nil {
		return err
	}
	_, err = s.relay.WriteToUDP(packet, s.relayTo)
	return err
}

func (s *ftunSOCKS5UDPAssociate) ReadLoop() error {
	packet := make([]byte, socks5UDPMaxDatagramSize)
	for {
		n, source, err := s.relay.ReadFromUDP(packet)
		if err != nil {
			return err
		}
		if !sameSOCKS5UDPAddr(source, s.relayTo) {
			continue
		}
		_, payload, err := parseSOCKS5UDPRequest(packet[:n])
		if err != nil {
			continue
		}
		if s.touch != nil {
			s.touch()
		}
		if _, err := s.listen.WriteToUDP(payload, s.client); err != nil {
			return err
		}
	}
}

func (s *ftunSOCKS5UDPAssociate) Close() {
	_ = s.relay.Close()
	_ = s.control.Close()
}
