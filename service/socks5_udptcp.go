package service

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// UDP datagrams carried between two pnet SOCKS5 servers use a framed TCP
// stream. Each frame is a self-describing SOCKS address, a 16-bit payload
// length, and the payload. The stream stays synchronized because every frame
// is fully consumed before the next one is read.

func writeSOCKS5UDPFrame(w io.Writer, address socks5Address, payload []byte) error {
	if len(payload) > socks5UDPMaxDatagramSize {
		return fmt.Errorf("SOCKS5 UDP datagram is too large")
	}
	header, err := encodeSOCKS5Address(address)
	if err != nil {
		return err
	}
	frame := make([]byte, len(header)+2+len(payload))
	copy(frame, header)
	binary.BigEndian.PutUint16(frame[len(header):], uint16(len(payload)))
	copy(frame[len(header)+2:], payload)
	return writeFull(w, frame)
}

func readSOCKS5UDPFrame(r io.Reader) (socks5Address, []byte, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return socks5Address{}, nil, err
	}
	address, err := readSOCKS5Address(r, atyp[0])
	if err != nil {
		return socks5Address{}, nil, err
	}
	address.atyp = atyp[0]
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return socks5Address{}, nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n > socks5UDPMaxDatagramSize {
		return socks5Address{}, nil, fmt.Errorf("SOCKS5 UDP datagram is too large")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return socks5Address{}, nil, err
	}
	return address, payload, nil
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		b = b[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

type udpTargetSet struct {
	mu    sync.Mutex
	addrs map[string]struct{}
}

func newUDPTargetSet() *udpTargetSet {
	return &udpTargetSet{addrs: make(map[string]struct{})}
}

func (s *udpTargetSet) send(conn *net.UDPConn, target *net.UDPAddr, payload []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !socks5UDPTargetAvailable(s.addrs, target) {
		return false
	}
	if _, err := conn.WriteToUDP(payload, target); err != nil {
		return false
	}
	// The response reader takes the same lock, so even a fast reply sees
	// the target after a successful send.
	s.addrs[target.String()] = struct{}{}
	return true
}

func (s *udpTargetSet) has(source *net.UDPAddr) bool {
	if source == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.addrs[source.String()]
	return ok
}

func handleSOCKS5UDPOverTCP(ctx context.Context, stream net.Conn, runtime *nodeRuntime) error {
	udp4, err4 := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	udp6, err6 := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero})
	if err4 != nil && err6 != nil {
		socks5WriteReply(stream, socks5ReplyGeneralFailure)
		return fmt.Errorf("listen UDP egress: %w", errors.Join(err4, err6))
	}
	if udp4 != nil {
		defer udp4.Close()
	}
	if udp6 != nil {
		defer udp6.Close()
	}
	if err := socks5WriteReplyAddrRSV(stream, socks5ReplyOK, socks5UDPOverTCP, &net.UDPAddr{IP: net.IPv4zero}); err != nil {
		return err
	}
	return relaySOCKS5UDPEgress(ctx, stream, udp4, udp6, runtime)
}

func relaySOCKS5UDPEgress(ctx context.Context, stream net.Conn, udp4, udp6 *net.UDPConn, runtime *nodeRuntime) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	targets := newUDPTargetSet()
	sockets := []*net.UDPConn{udp4, udp6}
	errc := make(chan error, 3)
	go func() {
		errc <- pumpFramesToUDP(ctx, stream, udp4, udp6, runtime, targets)
	}()
	var frameMu sync.Mutex
	readers := 0
	for _, conn := range sockets {
		if conn == nil {
			continue
		}
		readers++
		go func() {
			errc <- pumpUDPTargetsToFrames(conn, stream, targets, &frameMu)
		}()
	}
	context.AfterFunc(ctx, func() {
		for _, conn := range sockets {
			if conn != nil {
				_ = conn.Close()
			}
		}
		_ = stream.Close()
	})
	err := <-errc
	cancel()
	for range readers {
		<-errc
	}
	return ignoreSOCKS5Close(err)
}

func pumpFramesToUDP(ctx context.Context, stream net.Conn, udp4, udp6 *net.UDPConn, runtime *nodeRuntime, targets *udpTargetSet) error {
	for {
		address, payload, err := readSOCKS5UDPFrame(stream)
		if err != nil {
			return err
		}
		resolved, err := resolveSOCKS5UDPTargets(ctx, address, runtime)
		if err != nil {
			continue
		}
		for _, target := range resolved {
			conn := udp6
			if target.IP.To4() != nil {
				conn = udp4
			}
			if conn != nil && targets.send(conn, target, payload) {
				break
			}
		}
	}
}

func pumpUDPTargetsToFrames(udpConn *net.UDPConn, stream net.Conn, targets *udpTargetSet, frameMu *sync.Mutex) error {
	packet := make([]byte, socks5UDPMaxDatagramSize)
	for {
		n, source, err := udpConn.ReadFromUDP(packet)
		if err != nil {
			return err
		}
		source = cloneSOCKS5UDPAddr(source)
		if !targets.has(source) {
			continue
		}
		address, err := socks5AddressFromUDP(source)
		if err != nil {
			continue
		}
		frameMu.Lock()
		err = writeSOCKS5UDPFrame(stream, address, packet[:n])
		frameMu.Unlock()
		if err != nil {
			return err
		}
	}
}

func handleSOCKS5UDPViaUpstream(ctx context.Context, control net.Conn, declared socks5Address, runtime *nodeRuntime, upstream socks5Upstream) error {
	udpConn, err := listenSOCKS5UDP(control)
	if err != nil {
		socks5WriteReply(control, socks5ReplyGeneralFailure)
		return fmt.Errorf("listen UDP relay: %w", err)
	}
	defer udpConn.Close()
	clientConstraint, err := newSOCKS5UDPClientConstraint(ctx, declared)
	if err != nil {
		socks5WriteReply(control, socks5ReplyGeneralFailure)
		return fmt.Errorf("resolve UDP associate client address: %w", err)
	}
	stream, err := openUpstreamUDPOverTCP(ctx, upstream, runtime)
	if err != nil {
		socks5WriteReply(control, socks5ReplyHostUnreach)
		return err
	}
	defer stream.Close()
	if err := socks5WriteReplyAddr(control, socks5ReplyOK, udpConn.LocalAddr().(*net.UDPAddr)); err != nil {
		return err
	}

	controlDone := make(chan struct{})
	go func() {
		var oneByte [1]byte
		_, _ = control.Read(oneByte[:])
		close(controlDone)
		_ = udpConn.Close()
		_ = stream.Close()
	}()
	stop := context.AfterFunc(ctx, func() {
		_ = udpConn.Close()
		_ = stream.Close()
	})
	defer stop()

	var clientMu sync.Mutex
	var clientAddr *net.UDPAddr
	controlIP := socks5ControlRemoteIP(control)
	errc := make(chan error, 2)
	go func() {
		errc <- pumpLocalUDPToUpstream(udpConn, stream, controlIP, clientConstraint, &clientMu, &clientAddr)
	}()
	go func() {
		errc <- pumpUpstreamFramesToLocal(stream, udpConn, &clientMu, &clientAddr)
	}()
	err = <-errc
	_ = udpConn.Close()
	_ = stream.Close()
	<-errc
	select {
	case <-controlDone:
	default:
	}
	return ignoreSOCKS5Close(err)
}

func pumpLocalUDPToUpstream(udpConn *net.UDPConn, stream net.Conn, controlIP net.IP, constraint socks5UDPClientConstraint, clientMu *sync.Mutex, clientAddr **net.UDPAddr) error {
	packet := make([]byte, socks5UDPMaxDatagramSize)
	for {
		n, source, err := udpConn.ReadFromUDP(packet)
		if err != nil {
			return err
		}
		source = cloneSOCKS5UDPAddr(source)
		clientMu.Lock()
		current := *clientAddr
		clientMu.Unlock()
		if !socks5UDPIsClientPacket(source, controlIP, current, constraint) {
			continue
		}
		request, payload, err := parseSOCKS5UDPRequest(packet[:n])
		if err != nil {
			continue
		}
		clientMu.Lock()
		if *clientAddr == nil {
			*clientAddr = source
		}
		clientMu.Unlock()
		if err := writeSOCKS5UDPFrame(stream, request.address, payload); err != nil {
			return err
		}
	}
}

func pumpUpstreamFramesToLocal(stream net.Conn, udpConn *net.UDPConn, clientMu *sync.Mutex, clientAddr **net.UDPAddr) error {
	for {
		address, payload, err := readSOCKS5UDPFrame(stream)
		if err != nil {
			return err
		}
		clientMu.Lock()
		dest := cloneSOCKS5UDPAddr(*clientAddr)
		clientMu.Unlock()
		if dest == nil {
			continue
		}
		source, err := address.udpAddr()
		if err != nil {
			continue
		}
		response, err := encodeSOCKS5UDPResponse(source, payload)
		if err != nil {
			continue
		}
		if _, err := udpConn.WriteToUDP(response, dest); err != nil {
			return err
		}
	}
}

func (a socks5Address) udpAddr() (*net.UDPAddr, error) {
	ip := net.ParseIP(a.host)
	if ip == nil {
		return nil, fmt.Errorf("SOCKS5 UDP address %q is not an IP", a.host)
	}
	return &net.UDPAddr{IP: ip, Port: int(a.port)}, nil
}

func socks5AddressFromUDP(source *net.UDPAddr) (socks5Address, error) {
	if source == nil || source.IP == nil {
		return socks5Address{}, fmt.Errorf("missing UDP source address")
	}
	address := socks5Address{port: uint16(source.Port)}
	if ip4 := source.IP.To4(); ip4 != nil {
		address.atyp = socks5AtypIPv4
		address.host = ip4.String()
		return address, nil
	}
	if ip16 := source.IP.To16(); ip16 != nil {
		address.atyp = socks5AtypIPv6
		address.host = ip16.String()
		return address, nil
	}
	return socks5Address{}, fmt.Errorf("invalid UDP source address %q", source.IP)
}

func socks5AddressFromHostPort(hostport string) (socks5Address, error) {
	host, portText, err := net.SplitHostPort(hostport)
	if err != nil {
		return socks5Address{}, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 0 || port > 65535 {
		return socks5Address{}, fmt.Errorf("invalid port in %q", hostport)
	}
	address := socks5Address{port: uint16(port), host: host}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			address.atyp = socks5AtypIPv4
			address.host = ip4.String()
			return address, nil
		}
		address.atyp = socks5AtypIPv6
		return address, nil
	}
	address.atyp = socks5AtypDomain
	return address, nil
}

func dialUpstreamTCP(ctx context.Context, upstream socks5Upstream, hostport string, runtime *nodeRuntime) (net.Conn, error) {
	address, err := socks5AddressFromHostPort(hostport)
	if err != nil {
		return nil, err
	}
	return openUpstreamSOCKS5(ctx, upstream, runtime, socks5CmdTCP, 0, address)
}

func openUpstreamUDPOverTCP(ctx context.Context, upstream socks5Upstream, runtime *nodeRuntime) (net.Conn, error) {
	address := socks5Address{atyp: socks5AtypIPv4, host: "0.0.0.0"}
	return openUpstreamSOCKS5(ctx, upstream, runtime, socks5CmdUDP, socks5UDPOverTCP, address)
}

const socks5UpstreamSetupTimeout = 20 * time.Second

func openUpstreamSOCKS5(ctx context.Context, upstream socks5Upstream, runtime *nodeRuntime, command, reserved byte, address socks5Address) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, socks5UpstreamSetupTimeout)
	defer cancel()
	conn, err := dialRawSocks5Proxy(ctx, upstream.addr, runtime)
	if err != nil {
		return nil, err
	}
	// Interrupt reads and writes during setup, then hand off the stream
	// without the setup deadline or cancellation tied to it.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	err = socks5ClientNegotiate(conn, upstream.auth)
	if err == nil {
		err = socks5ClientCommand(conn, command, reserved, address)
	}
	stop()
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = ctxErr
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func dialRawSocks5Proxy(ctx context.Context, proxyAddr string, runtime *nodeRuntime) (net.Conn, error) {
	var (
		conn net.Conn
		err  error
	)
	if strings.HasPrefix(proxyAddr, "$") {
		if runtime == nil {
			return nil, fmt.Errorf("p2p socks5 proxy %s requires node runtime", proxyAddr)
		}
		conn, err = dialP2PTarget(ctx, proxyAddr[1:], runtime)
	} else {
		conn, err = netVirtDial(ctx, proxyAddr)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to socks5 proxy %s: %w", proxyAddr, err)
	}
	return conn, nil
}

func socks5ClientNegotiate(conn net.Conn, auth socks5Auth) error {
	method := byte(socks5NoAuth)
	if auth.required() {
		method = socks5UserPass
	}
	if err := writeFull(conn, []byte{socks5Version, 0x01, method}); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if reply[0] != socks5Version || reply[1] != method {
		return fmt.Errorf("socks5 upstream rejected authentication method")
	}
	if method == socks5UserPass {
		return socks5ClientUserPass(conn, auth)
	}
	return nil
}

func socks5ClientUserPass(conn net.Conn, auth socks5Auth) error {
	payload := make([]byte, 0, 3+len(auth.username)+len(auth.password))
	payload = append(payload, socks5UserPassVersion, byte(len(auth.username)))
	payload = append(payload, auth.username...)
	payload = append(payload, byte(len(auth.password)))
	payload = append(payload, auth.password...)
	if err := writeFull(conn, payload); err != nil {
		return err
	}
	status := make([]byte, 2)
	if _, err := io.ReadFull(conn, status); err != nil {
		return err
	}
	if status[0] != socks5UserPassVersion || status[1] != 0x00 {
		return fmt.Errorf("SOCKS5 authentication failed")
	}
	return nil
}

func socks5ClientCommand(conn net.Conn, command, reserved byte, address socks5Address) error {
	encoded, err := encodeSOCKS5Address(address)
	if err != nil {
		return err
	}
	request := make([]byte, 0, 3+len(encoded))
	request = append(request, socks5Version, command, reserved)
	request = append(request, encoded...)
	if err := writeFull(conn, request); err != nil {
		return err
	}
	replyReserved, replyCode, err := readSOCKS5Reply(conn)
	if err != nil {
		return err
	}
	if replyCode != socks5ReplyOK {
		return fmt.Errorf("socks5 command failed: %d", replyCode)
	}
	if command == socks5CmdUDP && reserved == socks5UDPOverTCP && replyReserved != socks5UDPOverTCP {
		return fmt.Errorf("socks5 upstream does not support UDP over TCP")
	}
	return nil
}

func readSOCKS5Reply(r io.Reader) (reserved, rep byte, err error) {
	hdr := make([]byte, 4)
	if _, err = io.ReadFull(r, hdr); err != nil {
		return 0, 0, err
	}
	if hdr[0] != socks5Version {
		return 0, 0, fmt.Errorf("bad SOCKS5 reply version")
	}
	if _, err = readSOCKS5Address(r, hdr[3]); err != nil {
		return 0, 0, err
	}
	return hdr[2], hdr[1], nil
}

func ignoreSOCKS5Close(err error) error {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
