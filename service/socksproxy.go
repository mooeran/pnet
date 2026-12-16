// socksproxy implements a minimal SOCKS5 proxy server (RFC 1928).
//
// CONNECT and UDP ASSOCIATE are supported. Non-pnet UDP targets are dialled
// directly unless socks5.upstream is set. The pnet stream tunnel does not carry
// UDP resources. A direct UDP ASSOCIATE uses a separate UDP socket. With an
// upstream, clients still use that socket locally, and datagrams are framed on
// one TCP connection to another pnet SOCKS5, which sends the real UDP.
// Authentication: no-authentication, or RFC 1929 username/password when both
// socks5.username and socks5.password are set.
//
// The listen address supports TCP ("127.0.0.1:1080") and Unix sockets
// ("/run/socks.sock" or "unix:///run/socks.sock").
//
// P2P routing: if the SOCKS5 destination hostname ends with ".pnet",
// the suffix is stripped and the remainder is treated as
// "peer_name.resource_name" — resolved and dialled via tunnel.Dial.
// Other TCP destinations use the configured upstream, or are dialled directly
// when there is no upstream.

package service

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"

	"pnet/config"

	log "github.com/sirupsen/logrus"
)

const (
	socks5Version                   = 0x05
	socks5CmdTCP                    = 0x01
	socks5CmdUDP                    = 0x03
	socks5AtypIPv4                  = 0x01
	socks5AtypDomain                = 0x03
	socks5AtypIPv6                  = 0x04
	socks5ReplyOK                   = 0x00
	socks5ReplyGeneralFailure       = 0x01
	socks5ReplyHostUnreach          = 0x04
	socks5ReplyCommandNotSupported  = 0x07
	socks5ReplyAddrTypeNotSupported = 0x08
	socks5NoAuth                    = 0x00
	socks5UserPass                  = 0x02
	socks5UserPassVersion           = 0x01
	socks5NoAcceptableMethods       = 0xff
	socks5UDPMaxDatagramSize        = 65535
	socks5UDPMaxTrackedTargets      = 256
	// socks5UDPOverTCP is the reserved byte on UDP ASSOCIATE that asks a pnet
	// SOCKS5 server to carry datagrams on this TCP connection.
	socks5UDPOverTCP = 0x01
)

type socks5Request struct {
	command  byte
	reserved byte
	address  socks5Address
}

type socks5Address struct {
	atyp byte
	host string
	port uint16
}

type socks5Auth struct {
	username string
	password string
}

func (a socks5Auth) required() bool {
	return a.username != "" || a.password != ""
}

type socks5Upstream struct {
	addr string
	auth socks5Auth
}

func (a socks5Address) hostPort() string {
	return net.JoinHostPort(a.host, strconv.Itoa(int(a.port)))
}

type socksListeners []*socksProxyService

func (s socksListeners) close() {
	for _, listener := range s {
		listener.close()
	}
}

func startSocksListeners(ctx context.Context, cfg config.SocksProxyConfig, runtime *nodeRuntime) (socksListeners, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if cfg.Listeners == nil {
		svc, err := startSocksProxy(ctx, cfg, runtime)
		if err != nil {
			return nil, err
		}
		return socksListeners{svc}, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	var result socksListeners
	for i, listener := range cfg.Listeners {
		svc, err := startSocksProxy(ctx, listener.ProxyConfig(), runtime)
		if err != nil {
			result.close()
			return nil, fmt.Errorf("socks5.listeners[%d]: %w", i, err)
		}
		result = append(result, svc)
	}
	return result, nil
}

// socksProxyService manages a running SOCKS5 listener.
type socksProxyService struct {
	ln     net.Listener
	cancel context.CancelFunc
}

// startSocksProxy starts a SOCKS5 proxy listener.
func startSocksProxy(ctx context.Context, cfg config.SocksProxyConfig, runtime *nodeRuntime) (*socksProxyService, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	listen := cfg.Listen
	if listen == "" {
		listen = "127.0.0.1:1080"
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	ln, err := NetListen(listen)
	if err != nil {
		return nil, fmt.Errorf("socks5 listen %s: %w", listen, err)
	}
	svcCtx, cancel := context.WithCancel(ctx)
	svc := &socksProxyService{ln: ln, cancel: cancel}
	log.WithFields(log.Fields{
		"listen":   listen,
		"auth":     cfg.Username != "",
		"upstream": cfg.Upstream != "",
	}).Info("pnet socks5 proxy started")
	go svc.serve(svcCtx, runtime, socks5Auth{username: cfg.Username, password: cfg.Password}, socks5Upstream{
		addr: cfg.Upstream,
		auth: socks5Auth{username: cfg.UpstreamUsername, password: cfg.UpstreamPassword},
	})
	return svc, nil
}

func (s *socksProxyService) close() {
	if s == nil {
		return
	}
	s.cancel()
	s.ln.Close()
}

func (s *socksProxyService) serve(ctx context.Context, runtime *nodeRuntime, auth socks5Auth, upstream socks5Upstream) {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				log.WithError(err).Warn("socks5 accept error")
				return
			}
		}
		go handleSOCKS5(ctx, conn, runtime, auth, upstream)
	}
}

func handleSOCKS5(ctx context.Context, conn net.Conn, runtime *nodeRuntime, auth socks5Auth, upstream socks5Upstream) {
	defer conn.Close()
	request, err := socks5Handshake(conn, auth)
	if err != nil {
		log.WithError(err).Debug("socks5 handshake failed")
		return
	}
	if request.command == socks5CmdUDP {
		var udpErr error
		switch {
		case request.reserved == socks5UDPOverTCP:
			if upstream.addr != "" {
				socks5WriteReply(conn, socks5ReplyCommandNotSupported)
				return
			}
			udpErr = handleSOCKS5UDPOverTCP(ctx, conn, runtime)
		case upstream.addr != "":
			udpErr = handleSOCKS5UDPViaUpstream(ctx, conn, request.address, runtime, upstream)
		default:
			udpErr = handleSOCKS5UDPAssociate(ctx, conn, request.address, runtime)
		}
		if udpErr != nil {
			log.WithError(udpErr).Debug("socks5 UDP associate failed")
		}
		return
	}
	hostport := request.address.hostPort()

	var remote net.Conn
	if isP2PSOCKSTarget(hostport) {
		host, _, _ := net.SplitHostPort(hostport)
		// strip ".pnet" suffix → "peer_name.resource_name"
		p2pTarget := host[:len(host)-len(".pnet")]
		remote, err = dialP2PTarget(ctx, p2pTarget, runtime)
	} else if upstream.addr != "" {
		if runtime != nil {
			hostport, err = runtime.rewriteHostPort(hostport)
			if err != nil {
				log.WithError(err).WithField("target", hostport).Debug("socks5 host.pnet rewrite failed")
				socks5WriteReply(conn, socks5ReplyHostUnreach)
				return
			}
		}
		remote, err = dialUpstreamTCP(ctx, upstream, hostport, runtime)
	} else {
		if runtime != nil {
			hostport, err = runtime.rewriteHostPort(hostport)
			if err != nil {
				log.WithError(err).WithField("target", hostport).Debug("socks5 host.pnet rewrite failed")
				socks5WriteReply(conn, socks5ReplyHostUnreach)
				return
			}
		}
		d := &net.Dialer{}
		remote, err = d.DialContext(ctx, "tcp", hostport)
	}
	if err != nil {
		log.WithError(err).WithField("target", hostport).Debug("socks5 dial failed")
		socks5WriteReply(conn, socks5ReplyHostUnreach)
		return
	}
	defer remote.Close()
	socks5WriteReply(conn, socks5ReplyOK)

	proxyBidirectionalCopy(conn, remote)
}

// socks5Handshake performs the SOCKS5 negotiation and parses the request.
func socks5Handshake(conn net.Conn, auth socks5Auth) (socks5Request, error) {
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return socks5Request{}, err
	}
	if buf[0] != socks5Version {
		return socks5Request{}, fmt.Errorf("not SOCKS5")
	}
	nmethods := int(buf[1])
	if nmethods == 0 {
		return socks5Request{}, fmt.Errorf("SOCKS5 method list is empty")
	}
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return socks5Request{}, err
	}
	selected := byte(socks5NoAuth)
	if auth.required() {
		selected = socks5UserPass
	}
	offered := false
	for _, method := range methods {
		if method == selected {
			offered = true
			break
		}
	}
	if !offered {
		_, _ = conn.Write([]byte{socks5Version, socks5NoAcceptableMethods})
		return socks5Request{}, fmt.Errorf("no supported authentication method")
	}
	if _, err := conn.Write([]byte{socks5Version, selected}); err != nil {
		return socks5Request{}, err
	}
	if selected == socks5UserPass {
		if err := socks5UserPassAuth(conn, auth); err != nil {
			return socks5Request{}, err
		}
	}
	// Request header
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return socks5Request{}, err
	}
	if hdr[0] != socks5Version {
		return socks5Request{}, fmt.Errorf("bad SOCKS5 request version")
	}
	if hdr[1] != socks5CmdTCP && hdr[1] != socks5CmdUDP {
		socks5WriteReply(conn, socks5ReplyCommandNotSupported)
		return socks5Request{}, fmt.Errorf("unsupported command %d", hdr[1])
	}
	if hdr[3] != socks5AtypIPv4 && hdr[3] != socks5AtypDomain && hdr[3] != socks5AtypIPv6 {
		socks5WriteReply(conn, socks5ReplyAddrTypeNotSupported)
		return socks5Request{}, fmt.Errorf("unknown atyp %d", hdr[3])
	}
	address, err := readSOCKS5Address(conn, hdr[3])
	if err != nil {
		return socks5Request{}, err
	}
	return socks5Request{command: hdr[1], reserved: hdr[2], address: address}, nil
}

func socks5UserPassAuth(conn net.Conn, auth socks5Auth) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}
	fail := func(reason string) error {
		_, _ = conn.Write([]byte{socks5UserPassVersion, 0x01})
		return fmt.Errorf("%s", reason)
	}
	if header[0] != socks5UserPassVersion {
		return fail("unsupported SOCKS5 auth version")
	}
	ulen := int(header[1])
	if ulen == 0 {
		return fail("empty SOCKS5 username")
	}
	user := make([]byte, ulen)
	if _, err := io.ReadFull(conn, user); err != nil {
		return err
	}
	var plenBuf [1]byte
	if _, err := io.ReadFull(conn, plenBuf[:]); err != nil {
		return err
	}
	plen := int(plenBuf[0])
	if plen == 0 {
		return fail("empty SOCKS5 password")
	}
	pass := make([]byte, plen)
	if _, err := io.ReadFull(conn, pass); err != nil {
		return err
	}
	userOK := subtle.ConstantTimeCompare(user, []byte(auth.username))
	passOK := subtle.ConstantTimeCompare(pass, []byte(auth.password))
	if userOK&passOK != 1 {
		return fail("SOCKS5 authentication failed")
	}
	if _, err := conn.Write([]byte{socks5UserPassVersion, 0x00}); err != nil {
		return err
	}
	return nil
}

func socks5WriteReply(conn net.Conn, rep byte) {
	_ = socks5WriteReplyAddr(conn, rep, &net.UDPAddr{IP: net.IPv4zero})
}

func socks5WriteReplyAddr(conn net.Conn, rep byte, addr *net.UDPAddr) error {
	return socks5WriteReplyAddrRSV(conn, rep, 0x00, addr)
}

func socks5WriteReplyAddrRSV(conn net.Conn, rep, reserved byte, addr *net.UDPAddr) error {
	ip := net.IPv4zero
	port := 0
	if addr != nil {
		if addr.IP != nil {
			ip = addr.IP
		}
		port = addr.Port
	}

	reply := []byte{socks5Version, rep, reserved}
	if ip4 := ip.To4(); ip4 != nil {
		reply = append(reply, socks5AtypIPv4)
		reply = append(reply, ip4...)
	} else if ip16 := ip.To16(); ip16 != nil {
		reply = append(reply, socks5AtypIPv6)
		reply = append(reply, ip16...)
	} else {
		reply = append(reply, socks5AtypIPv4, 0, 0, 0, 0)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	reply = append(reply, portBuf[:]...)
	_, err := conn.Write(reply)
	return err
}

func readSOCKS5Address(r io.Reader, atyp byte) (socks5Address, error) {
	address := socks5Address{atyp: atyp}
	switch atyp {
	case socks5AtypIPv4:
		ip := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(r, ip); err != nil {
			return socks5Address{}, err
		}
		address.host = net.IP(ip).String()
	case socks5AtypIPv6:
		ip := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(r, ip); err != nil {
			return socks5Address{}, err
		}
		address.host = net.IP(ip).String()
	case socks5AtypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return socks5Address{}, err
		}
		if lenBuf[0] == 0 {
			return socks5Address{}, fmt.Errorf("empty SOCKS5 domain")
		}
		domain := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(r, domain); err != nil {
			return socks5Address{}, err
		}
		address.host = string(domain)
	default:
		return address, fmt.Errorf("unknown atyp %d", atyp)
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return socks5Address{}, err
	}
	address.port = binary.BigEndian.Uint16(portBuf[:])
	return address, nil
}

func parseSOCKS5Address(packet []byte) (socks5Address, int, error) {
	if len(packet) < 1 {
		return socks5Address{}, 0, io.ErrUnexpectedEOF
	}
	atyp := packet[0]
	address := socks5Address{atyp: atyp}
	offset := 1
	switch atyp {
	case socks5AtypIPv4:
		if len(packet) < offset+net.IPv4len {
			return socks5Address{}, 0, io.ErrUnexpectedEOF
		}
		address.host = net.IP(packet[offset : offset+net.IPv4len]).String()
		offset += net.IPv4len
	case socks5AtypIPv6:
		if len(packet) < offset+net.IPv6len {
			return socks5Address{}, 0, io.ErrUnexpectedEOF
		}
		address.host = net.IP(packet[offset : offset+net.IPv6len]).String()
		offset += net.IPv6len
	case socks5AtypDomain:
		if len(packet) < offset+1 {
			return socks5Address{}, 0, io.ErrUnexpectedEOF
		}
		domainLen := int(packet[offset])
		offset++
		if domainLen == 0 {
			return socks5Address{}, 0, fmt.Errorf("empty SOCKS5 domain")
		}
		if len(packet) < offset+domainLen {
			return socks5Address{}, 0, io.ErrUnexpectedEOF
		}
		address.host = string(packet[offset : offset+domainLen])
		offset += domainLen
	default:
		return socks5Address{}, 0, fmt.Errorf("unknown atyp %d", atyp)
	}
	if len(packet) < offset+2 {
		return socks5Address{}, 0, io.ErrUnexpectedEOF
	}
	address.port = binary.BigEndian.Uint16(packet[offset : offset+2])
	offset += 2
	return address, offset, nil
}

func handleSOCKS5UDPAssociate(ctx context.Context, control net.Conn, declaredClient socks5Address, runtime *nodeRuntime) error {
	udpConn, err := listenSOCKS5UDP(control)
	if err != nil {
		socks5WriteReply(control, socks5ReplyGeneralFailure)
		return fmt.Errorf("listen UDP relay: %w", err)
	}
	defer udpConn.Close()
	clientConstraint, err := newSOCKS5UDPClientConstraint(ctx, declaredClient)
	if err != nil {
		socks5WriteReply(control, socks5ReplyGeneralFailure)
		return fmt.Errorf("resolve UDP associate client address: %w", err)
	}
	if err := socks5WriteReplyAddr(control, socks5ReplyOK, udpConn.LocalAddr().(*net.UDPAddr)); err != nil {
		return fmt.Errorf("write UDP associate reply: %w", err)
	}

	controlDone := make(chan struct{})
	go func() {
		var oneByte [1]byte
		_, _ = control.Read(oneByte[:])
		close(controlDone)
		_ = udpConn.Close()
	}()
	go func() {
		select {
		case <-ctx.Done():
			_ = udpConn.Close()
		case <-controlDone:
		}
	}()

	controlIP := socks5ControlRemoteIP(control)
	var clientAddr *net.UDPAddr
	targetAddrs := make(map[string]struct{})
	packet := make([]byte, socks5UDPMaxDatagramSize)
	for {
		n, source, err := udpConn.ReadFromUDP(packet)
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			case <-controlDone:
				return nil
			default:
			}
			return err
		}
		source = cloneSOCKS5UDPAddr(source)
		if socks5UDPIsClientPacket(source, controlIP, clientAddr, clientConstraint) {
			request, payload, err := parseSOCKS5UDPRequest(packet[:n])
			if err != nil {
				continue
			}
			if clientAddr == nil {
				clientAddr = source
			}
			targets, err := resolveSOCKS5UDPTargets(ctx, request.address, runtime)
			if err != nil {
				continue
			}
			for _, target := range targets {
				if !socks5UDPTargetAvailable(targetAddrs, target) {
					continue
				}
				if _, err := udpConn.WriteToUDP(payload, target); err != nil {
					continue
				}
				target = cloneSOCKS5UDPAddr(target)
				if !trackSOCKS5UDPTarget(targetAddrs, target) {
					continue
				}
				break
			}
			continue
		}

		if clientAddr == nil {
			continue
		}
		if _, ok := targetAddrs[source.String()]; !ok {
			continue
		}
		response, err := encodeSOCKS5UDPResponse(source, packet[:n])
		if err != nil {
			continue
		}
		_, _ = udpConn.WriteToUDP(response, clientAddr)
	}
}

func listenSOCKS5UDP(control net.Conn) (*net.UDPConn, error) {
	network := "udp4"
	ip := net.IPv4zero
	if addr, ok := control.LocalAddr().(*net.TCPAddr); ok {
		if addr.IP != nil && addr.IP.To4() == nil {
			network = "udp6"
			ip = addr.IP
		} else if addr.IP != nil {
			ip = addr.IP.To4()
		}
	} else {
		// Unix and virtual SOCKS connections are local to this process.
		ip = net.IPv4(127, 0, 0, 1)
	}
	return net.ListenUDP(network, &net.UDPAddr{IP: ip, Port: 0})
}

func socks5ControlRemoteIP(control net.Conn) net.IP {
	addr, ok := control.RemoteAddr().(*net.TCPAddr)
	if !ok || addr.IP == nil || addr.IP.IsUnspecified() {
		return nil
	}
	return append(net.IP(nil), addr.IP...)
}

func cloneSOCKS5UDPAddr(addr *net.UDPAddr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	clone := *addr
	clone.IP = append(net.IP(nil), addr.IP...)
	return &clone
}

func sameSOCKS5UDPAddr(left, right *net.UDPAddr) bool {
	return left != nil && right != nil && left.Port == right.Port && left.Zone == right.Zone && left.IP.Equal(right.IP)
}

type socks5UDPClientConstraint struct {
	ips  []net.IP
	port int
}

func newSOCKS5UDPClientConstraint(ctx context.Context, declared socks5Address) (socks5UDPClientConstraint, error) {
	constraint := socks5UDPClientConstraint{port: int(declared.port)}
	if ip := net.ParseIP(declared.host); ip != nil {
		if !ip.IsUnspecified() {
			constraint.ips = []net.IP{append(net.IP(nil), ip...)}
		}
		return constraint, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", declared.host)
	if err != nil {
		return socks5UDPClientConstraint{}, err
	}
	constraint.ips = ips
	return constraint, nil
}

func (c socks5UDPClientConstraint) matches(source *net.UDPAddr) bool {
	if c.port != 0 && c.port != source.Port {
		return false
	}
	if len(c.ips) == 0 {
		return true
	}
	for _, ip := range c.ips {
		if ip.Equal(source.IP) {
			return true
		}
	}
	return false
}

func socks5UDPIsClientPacket(source *net.UDPAddr, controlIP net.IP, clientAddr *net.UDPAddr, constraint socks5UDPClientConstraint) bool {
	if sameSOCKS5UDPAddr(source, clientAddr) {
		return true
	}
	if clientAddr != nil {
		return false
	}
	return constraint.matches(source) && (controlIP == nil || controlIP.Equal(source.IP))
}

func socks5UDPTargetAvailable(targetAddrs map[string]struct{}, target *net.UDPAddr) bool {
	if target == nil || target.IP == nil {
		return false
	}
	if _, ok := targetAddrs[target.String()]; ok {
		return true
	}
	return len(targetAddrs) < socks5UDPMaxTrackedTargets
}

func trackSOCKS5UDPTarget(targetAddrs map[string]struct{}, target *net.UDPAddr) bool {
	if !socks5UDPTargetAvailable(targetAddrs, target) {
		return false
	}
	targetAddrs[target.String()] = struct{}{}
	return true
}

func parseSOCKS5UDPRequest(packet []byte) (socks5Request, []byte, error) {
	if len(packet) < 4 {
		return socks5Request{}, nil, io.ErrUnexpectedEOF
	}
	if packet[0] != 0 || packet[1] != 0 {
		return socks5Request{}, nil, fmt.Errorf("invalid SOCKS5 UDP reserved bytes")
	}
	if packet[2] != 0 {
		return socks5Request{}, nil, fmt.Errorf("fragmented SOCKS5 UDP packet is unsupported")
	}
	address, consumed, err := parseSOCKS5Address(packet[3:])
	if err != nil {
		return socks5Request{}, nil, err
	}
	return socks5Request{command: socks5CmdUDP, address: address}, packet[3+consumed:], nil
}

func resolveSOCKS5UDPTargets(ctx context.Context, address socks5Address, runtime *nodeRuntime) ([]*net.UDPAddr, error) {
	hostport := address.hostPort()
	if isP2PSOCKSTarget(hostport) {
		return nil, fmt.Errorf("UDP target %s cannot use the stream pnet tunnel", hostport)
	}
	if runtime != nil {
		var err error
		hostport, err = runtime.rewriteHostPort(hostport)
		if err != nil {
			return nil, err
		}
	}
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return []*net.UDPAddr{{IP: ip, Port: int(address.port)}}, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("host %q has no IP addresses", host)
	}
	targets := make([]*net.UDPAddr, 0, len(ips))
	for _, ip := range ips {
		targets = append(targets, &net.UDPAddr{IP: ip, Port: int(address.port)})
	}
	return targets, nil
}

func encodeSOCKS5UDPResponse(source *net.UDPAddr, payload []byte) ([]byte, error) {
	if source == nil || source.IP == nil {
		return nil, fmt.Errorf("missing UDP source address")
	}
	address := socks5Address{port: uint16(source.Port)}
	if ip4 := source.IP.To4(); ip4 != nil {
		address.atyp = socks5AtypIPv4
		address.host = ip4.String()
	} else if ip16 := source.IP.To16(); ip16 != nil {
		address.atyp = socks5AtypIPv6
		address.host = ip16.String()
	} else {
		return nil, fmt.Errorf("invalid UDP source address %q", source.IP)
	}
	header, err := encodeSOCKS5Address(address)
	if err != nil {
		return nil, err
	}
	packet := make([]byte, 0, 3+len(header)+len(payload))
	packet = append(packet, 0, 0, 0)
	packet = append(packet, header...)
	if len(packet)+len(payload) > socks5UDPMaxDatagramSize {
		return nil, fmt.Errorf("SOCKS5 UDP response is too large")
	}
	return append(packet, payload...), nil
}

func encodeSOCKS5Address(address socks5Address) ([]byte, error) {
	encoded := []byte{address.atyp}
	switch address.atyp {
	case socks5AtypIPv4:
		ip := net.ParseIP(address.host).To4()
		if ip == nil {
			return nil, fmt.Errorf("invalid IPv4 address %q", address.host)
		}
		encoded = append(encoded, ip...)
	case socks5AtypIPv6:
		ip := net.ParseIP(address.host).To16()
		if ip == nil || ip.To4() != nil {
			return nil, fmt.Errorf("invalid IPv6 address %q", address.host)
		}
		encoded = append(encoded, ip...)
	case socks5AtypDomain:
		if len(address.host) == 0 || len(address.host) > 255 {
			return nil, fmt.Errorf("invalid SOCKS5 domain %q", address.host)
		}
		encoded = append(encoded, byte(len(address.host)))
		encoded = append(encoded, address.host...)
	default:
		return nil, fmt.Errorf("unknown atyp %d", address.atyp)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], address.port)
	return append(encoded, portBuf[:]...), nil
}

// isP2PSOCKSTarget returns true if the host part ends with ".pnet".
func isP2PSOCKSTarget(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	return len(host) > 8 && host[len(host)-8:] == ".pnet"
}
