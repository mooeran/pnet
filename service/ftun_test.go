package service

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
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
