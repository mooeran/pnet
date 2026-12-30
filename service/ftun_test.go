package service

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"pnet/config"
)

func TestFtunDialGuardLimitsConcurrentDials(t *testing.T) {
	guard := newFtunDialGuard(1)
	if err := guard.Begin(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := guard.Begin(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("second Begin() error = %v, want context.Canceled", err)
	}
	guard.End(nil)
}

func TestFtunDialGuardBackoffState(t *testing.T) {
	guard := newFtunDialGuard(1)
	guard.fails = 5
	guard.slots <- struct{}{}
	guard.End(errors.New("dial failed"))
	if guard.fails != 5 {
		t.Fatalf("fails = %d, want capped value 5", guard.fails)
	}
	guard.slots <- struct{}{}
	guard.End(nil)
	if guard.fails != 0 {
		t.Fatalf("fails = %d after success, want 0", guard.fails)
	}
}

// ---- test helpers ----

// newEchoTCPServer starts a plain TCP echo server and returns its address.
func newEchoTCPServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c) //nolint:errcheck
		}
	}()
	return ln.Addr().String()
}

// newNoAuthSocks5Server starts a minimal no-auth SOCKS5 server and returns its
// address.  Only the CONNECT command is handled; suitable for unit tests.
func newNoAuthSocks5Server(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks5 listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTestSocks5Conn(c)
		}
	}()
	return ln.Addr().String()
}

// serveTestSocks5Conn handles a single SOCKS5 CONNECT session.
func serveTestSocks5Conn(c net.Conn) {
	defer c.Close()

	// Greeting: VER NMETHODS [METHODS…]
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	// No-auth selection.
	c.Write([]byte{0x05, 0x00}) //nolint:errcheck

	// Request: VER CMD RSV ATYP
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	if req[1] != 0x01 { // CONNECT only
		return
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03: // domain
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			return
		}
		dom := make([]byte, lb[0])
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	portB := make([]byte, 2)
	if _, err := io.ReadFull(c, portB); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(portB[0])<<8|int(portB[1])))

	remote, err := net.Dial("tcp", target)
	if err != nil {
		c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
		return
	}
	defer remote.Close()
	// Success reply: VER REP RSV ATYP BND.ADDR(0.0.0.0) BND.PORT(0)
	c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) //nolint:errcheck

	done := make(chan struct{})
	go func() { defer close(done); io.Copy(remote, c) }() //nolint:errcheck
	io.Copy(c, remote)                                    //nolint:errcheck
	<-done
}

// echoExchange writes msg over conn, reads back the same bytes, and asserts equality.
func echoExchange(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(3 * time.Second)) //nolint
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != msg {
		t.Errorf("echo mismatch: want %q got %q", msg, got)
	}
}

// ---- tests ----

// TestParseP2PAddr verifies that parseP2PAddr correctly splits on the first "/"
// and that dots in peer_name or resource_name cause no ambiguity.
func TestParseP2PAddr(t *testing.T) {
	cases := []struct {
		input    string
		peer     string
		resource string
		wantErr  bool
	}{
		// Basic case.
		{"node1/echo", "node1", "echo", false},
		// Dot in resource_name – old dot-based format would have misidentified this.
		{"node1/db.replica", "node1", "db.replica", false},
		// Dot in peer_name.
		{"node1.example.test/echo", "node1.example.test", "echo", false},
		// Dots in both components.
		{"node1.example.test/db.replica.svc", "node1.example.test", "db.replica.svc", false},
		// Extra slashes in resource_name are allowed (become part of resource_name).
		{"node1/a/b", "node1", "a/b", false},
		// Missing slash → error.
		{"nodename", "", "", true},
		// Dots only, no slash → error.
		{"node.example.name", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			peer, resource, err := parseP2PAddr(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got nil", tc.input)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.input, err)
			}
			if peer != tc.peer {
				t.Errorf("peer: got %q, want %q", peer, tc.peer)
			}
			if resource != tc.resource {
				t.Errorf("resource: got %q, want %q", resource, tc.resource)
			}
		})
	}
}

// TestDialFtunTargetDirectTCP verifies that dialFtunTarget can forward to a
// plain TCP address without a SOCKS5 proxy.
func TestDialFtunTargetDirectTCP(t *testing.T) {
	echoAddr := newEchoTCPServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := dialFtunTarget(ctx, echoAddr, "", nil)
	if err != nil {
		t.Fatalf("dialFtunTarget: %v", err)
	}
	defer conn.Close()
	echoExchange(t, conn, "hello-ftun")
}

// TestDialViaSocks5TCP verifies that dialViaSocks5 can connect to a TCP target
// through an in-process no-auth SOCKS5 server.
func TestDialViaSocks5TCP(t *testing.T) {
	echoAddr := newEchoTCPServer(t)
	proxyAddr := newNoAuthSocks5Server(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := dialViaSocks5(ctx, proxyAddr, echoAddr, nil)
	if err != nil {
		t.Fatalf("dialViaSocks5: %v", err)
	}
	defer conn.Close()
	echoExchange(t, conn, "via-socks5")
}

// TestDialFtunTargetViaSocks5 verifies that dialFtunTarget routes a plain TCP
// target through the SOCKS5 proxy when socks5_proxy is set.
func TestDialFtunTargetViaSocks5(t *testing.T) {
	echoAddr := newEchoTCPServer(t)
	proxyAddr := newNoAuthSocks5Server(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := dialFtunTarget(ctx, echoAddr, proxyAddr, nil)
	if err != nil {
		t.Fatalf("dialFtunTarget via socks5: %v", err)
	}
	defer conn.Close()
	echoExchange(t, conn, "via-ftun-socks5")
}

func startUDPEchoLoop(t *testing.T) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, source, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], source)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

func ftunUDPListenAddr(t *testing.T, svc *ftunService) string {
	t.Helper()
	if svc == nil || len(svc.udpConns) == 0 {
		t.Fatal("no ftun UDP listeners")
	}
	return svc.udpConns[0].LocalAddr().String()
}

func udpEchoThroughFtun(t *testing.T, ftunAddr, msg string) {
	t.Helper()
	conn, err := net.Dial("udp", ftunAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline := time.Now().Add(3 * time.Second)
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		n, err := conn.Read(buf)
		if err == nil && string(buf[:n]) == msg {
			return
		}
	}
	t.Fatalf("UDP echo through ftun %s failed for %q", ftunAddr, msg)
}

func TestFtunDirectUDP(t *testing.T) {
	echo := startUDPEchoLoop(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	svc, err := startFtun(ctx, []config.FtunConfig{{
		Listen: "udp://127.0.0.1:0",
		Target: echo.String(),
	}}, nil)
	if err != nil {
		t.Fatalf("startFtun: %v", err)
	}
	defer svc.close()
	ftunAddr := ftunUDPListenAddr(t, svc)
	udpEchoThroughFtun(t, ftunAddr, "direct-udp")
	udpEchoThroughFtun(t, ftunAddr, "direct-udp-2")
}

func TestFtunUDPViaSOCKS5Associate(t *testing.T) {
	echo := startUDPEchoLoop(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	proxy, err := startSocksProxy(ctx, config.SocksProxyConfig{Enabled: true, Listen: "127.0.0.1:0"}, nil)
	if err != nil {
		t.Fatalf("startSocksProxy: %v", err)
	}
	defer proxy.close()
	svc, err := startFtun(ctx, []config.FtunConfig{{
		Listen:      "udp://127.0.0.1:0",
		Target:      echo.String(),
		Socks5Proxy: proxy.ln.Addr().String(),
	}}, nil)
	if err != nil {
		t.Fatalf("startFtun: %v", err)
	}
	defer svc.close()
	udpEchoThroughFtun(t, ftunUDPListenAddr(t, svc), "udp-via-socks5")
}

func TestFtunUDPViaVirtualSOCKS5(t *testing.T) {
	echo := startUDPEchoLoop(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mgr := NewVirtSrvMgr(ctx)
	prev := VSMgr
	VSMgr = mgr
	defer func() { VSMgr = prev }()
	proxy, err := startSocksProxy(ctx, config.SocksProxyConfig{Enabled: true, Listen: "@ftun-udp-socks"}, nil)
	if err != nil {
		t.Fatalf("startSocksProxy: %v", err)
	}
	defer proxy.close()
	svc, err := startFtun(ctx, []config.FtunConfig{{
		Listen:      "udp://127.0.0.1:0",
		Target:      echo.String(),
		Socks5Proxy: "@ftun-udp-socks",
	}}, nil)
	if err != nil {
		t.Fatalf("startFtun: %v", err)
	}
	defer svc.close()
	udpEchoThroughFtun(t, ftunUDPListenAddr(t, svc), "udp-via-stream-socks5")
}

func TestStartFtunRejectsUDPPeerTarget(t *testing.T) {
	_, err := startFtun(context.Background(), []config.FtunConfig{{
		Listen: "udp://127.0.0.1:0",
		Target: "$peer/dns",
	}}, nil)
	if err == nil {
		t.Fatal("startFtun() returned nil, want UDP target error")
	}
}

func listenLoopbackUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestFtunSOCKS5UDPAssociateIgnoresSpoofedSource(t *testing.T) {
	listen := listenLoopbackUDP(t)
	client := listenLoopbackUDP(t)
	relaySock := listenLoopbackUDP(t)
	relayPeer := listenLoopbackUDP(t)
	spoofPeer := listenLoopbackUDP(t)

	var touched atomic.Bool
	sender := &ftunSOCKS5UDPAssociate{
		relay:   relaySock,
		relayTo: relayPeer.LocalAddr().(*net.UDPAddr),
		listen:  listen,
		client:  client.LocalAddr().(*net.UDPAddr),
		touch:   func() { touched.Store(true) },
	}
	done := make(chan error, 1)
	go func() {
		done <- sender.ReadLoop()
	}()

	spoofPacket, err := encodeSOCKS5UDPResponse(relayPeer.LocalAddr().(*net.UDPAddr), []byte("spoofed"))
	if err != nil {
		t.Fatal(err)
	}
	legitPacket, err := encodeSOCKS5UDPResponse(relayPeer.LocalAddr().(*net.UDPAddr), []byte("legit"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spoofPeer.WriteToUDP(spoofPacket, relaySock.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if _, err := relayPeer.WriteToUDP(legitPacket, relaySock.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := client.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("client ReadFromUDP: %v", err)
	}
	if got := string(buf[:n]); got != "legit" {
		t.Fatalf("client received %q, want %q", got, "legit")
	}
	if !touched.Load() {
		t.Fatal("expected touch callback to be invoked on valid reply")
	}

	_ = relaySock.Close()
	<-done
}

func TestFtunUDPReapIdleRemovesStaleSession(t *testing.T) {
	staleCtx, staleCancel := context.WithCancel(context.Background())
	defer staleCancel()
	freshCtx, freshCancel := context.WithCancel(context.Background())
	defer freshCancel()

	stale := &ftunUDPSession{key: "127.0.0.1:1001", cancel: staleCancel}
	stale.last.Store(time.Now().Add(-ftunUDPIdleTimeout - time.Second).UnixNano())
	fresh := &ftunUDPSession{key: "127.0.0.1:1002", cancel: freshCancel}
	fresh.touch()

	ln := &ftunUDPListener{
		sessions: map[string]*ftunUDPSession{
			stale.key: stale,
			fresh.key: fresh,
		},
	}
	ln.reapOnce()

	if _, ok := ln.sessions[stale.key]; ok {
		t.Fatalf("stale session %q was not removed", stale.key)
	}
	if staleCtx.Err() == nil {
		t.Fatal("stale session context was not canceled")
	}
	if _, ok := ln.sessions[fresh.key]; !ok {
		t.Fatalf("fresh session %q was unexpectedly removed", fresh.key)
	}
	if freshCtx.Err() != nil {
		t.Fatalf("fresh session context was canceled: %v", freshCtx.Err())
	}
}
