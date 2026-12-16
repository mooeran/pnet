package httptun

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

type sessionConnKey struct{}

type sessionRequest struct {
	conn any
	id   string
	kind string
}

type sessionTransportFixture struct {
	client    *Client
	transport *adaptiveHTTPTransport
	target    *net.TCPListener
	tcp       *httptest.Server
	h3        *http3.Server
	tcpDials  atomic.Int32

	mu       sync.Mutex
	requests []sessionRequest
	closed   map[net.Conn]bool
	rejectUp string
	abortUp  string
}

func newSessionTransportFixture(t *testing.T, protocol string, idleTimeout time.Duration) *sessionTransportFixture {
	t.Helper()
	f := &sessionTransportFixture{target: targetListener(t), closed: make(map[net.Conn]bool)}
	server, err := NewServer(ServerConfig{
		TunnelPath: "/tun", AllowTargets: []string{f.target.Addr().String()}, RotateInterval: 80 * time.Millisecond, rotateGrace: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind, path, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/tun/"), "/")
		id, _, _ := strings.Cut(path, "/")
		if r.Method == http.MethodHead {
			server.ServeHTTP(w, r)
			return
		}
		f.mu.Lock()
		f.requests = append(f.requests, sessionRequest{conn: r.Context().Value(sessionConnKey{}), id: id, kind: kind})
		reject := kind == "up" && f.rejectUp == id
		abort := kind == "up" && f.abortUp == id
		f.mu.Unlock()
		if abort {
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Context().Value(sessionConnKey{}).(net.Conn).Close()
			return
		}
		if reject {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		server.ServeHTTP(w, r)
	})
	f.tcp = httptest.NewUnstartedServer(handler)
	f.tcp.Config.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		return context.WithValue(ctx, sessionConnKey{}, conn)
	}
	f.tcp.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			f.tcpDials.Add(1)
		case http.StateClosed:
			f.mu.Lock()
			f.closed[conn] = true
			f.mu.Unlock()
		}
	}
	f.tcp.Config.IdleTimeout = idleTimeout
	f.tcp.EnableHTTP2 = protocol == "h2"
	if protocol == "http" {
		f.tcp.Start()
	} else {
		f.tcp.StartTLS()
	}
	t.Cleanup(f.tcp.Close)
	t.Cleanup(server.Close)
	if protocol == "h3" {
		pc, err := net.ListenPacket("udp", strings.TrimPrefix(f.tcp.URL, "https://"))
		if err != nil {
			t.Fatal(err)
		}
		f.h3 = &http3.Server{
			TLSConfig: f.tcp.TLS, Handler: handler,
			ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
				return context.WithValue(ctx, sessionConnKey{}, conn)
			},
		}
		t.Cleanup(func() { _ = f.h3.Close(); _ = pc.Close() })
		go func() { _ = f.h3.Serve(pc) }()
	}
	f.client, f.transport = tlsTestClient(t, f.tcp, f.target.Addr().String(), protocol == "h3", "")
	f.transport.probeTimeout = time.Second
	if err := f.client.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if protocol == "h3" {
		// Trigger the normal asynchronous probe with a real session on TCP.
		warmup, target, _, _ := f.open(t)
		_ = warmup.Close()
		requireClosed(t, target)
		f.transport.probeWG.Wait()
		f.transport.mu.Lock()
		useH3 := f.transport.useH3
		f.transport.mu.Unlock()
		if !useH3 {
			t.Fatal("HTTP/3 probe did not select QUIC")
		}
	}
	return f
}

func waitForSessionCondition(t *testing.T, label string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", label)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (f *sessionTransportFixture) matching(kind, id string) []sessionRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	var found []sessionRequest
	for _, req := range f.requests {
		if req.kind == kind && (id == "" || req.id == id) {
			found = append(found, req)
		}
	}
	return found
}

func (f *sessionTransportFixture) open(t *testing.T) (local, target *net.TCPConn, open sessionRequest, id string) {
	t.Helper()
	opens := len(f.matching("open", ""))
	known := make(map[string]bool)
	for _, down := range f.matching("down", "") {
		known[down.id] = true
	}
	local, target = dialLocalTunnel(t, f.client), acceptTarget(t, f.target)
	open = f.matching("open", "")[opens]
	waitForSessionCondition(t, "initial down", func() bool {
		for _, down := range f.matching("down", "") {
			if !known[down.id] {
				id = down.id
				return true
			}
		}
		return false
	})
	return
}

func (f *sessionTransportFixture) awaitClosed(t *testing.T, conn any) {
	t.Helper()
	waitForSessionCondition(t, "session connection closure", func() bool {
		if conn, ok := conn.(*quic.Conn); ok {
			return conn.Context().Err() != nil
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.closed[conn.(net.Conn)]
	})
}

func (f *sessionTransportFixture) assertReuse(t *testing.T, open sessionRequest, id string, multiplexed bool) {
	t.Helper()
	waitForSessionCondition(t, "rotated down", func() bool { return len(f.matching("down", id)) >= 2 })
	downs, ups := f.matching("down", id), f.matching("up", id)
	if len(ups) == 0 {
		t.Fatal("no upload request observed")
	}
	for _, req := range append(ups, f.matching("close", id)...) {
		if req.conn != open.conn {
			t.Fatalf("%s used another control connection", req.kind)
		}
	}
	seen := make(map[any]bool)
	for _, req := range downs {
		if multiplexed && req.conn != open.conn {
			t.Fatal("down used another multiplexed connection")
		}
		if !multiplexed && (req.conn == open.conn || seen[req.conn]) {
			t.Fatal("HTTP/1 down reused a connection")
		}
		seen[req.conn] = true
	}
}

func TestSessionConnectionsIsolateFailuresAndClose(t *testing.T) {
	for _, protocol := range []string{"h2", "h1", "http", "h3"} {
		t.Run(protocol, func(t *testing.T) {
			f := newSessionTransportFixture(t, protocol, 0)
			localA, targetA, openA, idA := f.open(t)
			localB, targetB, openB, idB := f.open(t)
			if openA.conn == nil || openA.conn == openB.conn || openB.conn == nil {
				t.Fatal("sessions did not get distinct connections")
			}
			multiplexed := protocol == "h2" || protocol == "h3"
			for _, pair := range [][2]*net.TCPConn{{localA, targetA}, {localB, targetB}} {
				transfer(t, pair[0], pair[1], bytePattern(32771, 53))
				transfer(t, pair[1], pair[0], bytePattern(15997, 11))
			}
			f.assertReuse(t, openA, idA, multiplexed)
			f.assertReuse(t, openB, idB, multiplexed)
			if protocol == "h2" && f.tcpDials.Load() != 2 {
				t.Fatalf("HTTP/2 accepted %d TCP connections, want 2", f.tcpDials.Load())
			}
			if protocol == "h3" {
				a, okA := openA.conn.(*quic.Conn)
				b, okB := openB.conn.(*quic.Conn)
				if !okA || !okB || a.RemoteAddr().String() != b.RemoteAddr().String() {
					t.Fatal("expected distinct QUIC connections on the same UDP socket")
				}
			}

			uploadsA := len(f.matching("up", idA))
			switch conn := openA.conn.(type) {
			case *quic.Conn:
				_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
			case net.Conn:
				if protocol == "h2" {
					_ = conn.Close()
				} else {
					// Disconnect after the upload has reached the server.
					f.mu.Lock()
					f.abortUp = idA
					f.mu.Unlock()
					if _, err := localA.Write([]byte("abort upload")); err != nil {
						t.Fatal(err)
					}
				}
			}
			requireClosed(t, localA)
			requireClosed(t, targetA)
			f.awaitClosed(t, openA.conn)
			if !multiplexed {
				waitForSessionCondition(t, "close after failed upload", func() bool { return len(f.matching("close", idA)) == 1 })
				if got := len(f.matching("up", idA)); got != uploadsA+1 {
					t.Fatalf("got %d upload attempts after disconnect, want 1", got-uploadsA)
				}
			}
			transfer(t, localB, targetB, bytePattern(71743, 17))
			transfer(t, targetB, localB, bytePattern(70129, 31))

			// Reject B's next upload while its control connection can still carry /close.
			f.mu.Lock()
			f.rejectUp = idB
			f.mu.Unlock()
			if _, err := localB.Write([]byte("rejected upload")); err != nil {
				t.Fatal(err)
			}
			requireClosed(t, localB)
			requireClosed(t, targetB)
			waitForSessionCondition(t, "close request", func() bool { return len(f.matching("close", idB)) == 1 })
			f.assertReuse(t, openB, idB, multiplexed)
			f.awaitClosed(t, openB.conn)
		})
	}
}

func TestSessionContinuesDownloadAfterHTTPIdleTimeout(t *testing.T) {
	for _, protocol := range []string{"h1", "http", "h2"} {
		t.Run(protocol, func(t *testing.T) {
			const idleTimeout = 250 * time.Millisecond
			f := newSessionTransportFixture(t, protocol, idleTimeout)
			local, target, open, id := f.open(t)
			ticker := time.NewTicker(40 * time.Millisecond)
			defer ticker.Stop()
			for i := range 15 {
				<-ticker.C
				transfer(t, target, local, []byte{byte(i)})
			}
			if protocol != "h2" {
				f.awaitClosed(t, open.conn)
			}
			transfer(t, local, target, []byte("upload after idle"))
			ups := f.matching("up", id)
			if len(ups) != 1 {
				t.Fatalf("got %d uploads after idle, want 1", len(ups))
			}
			if protocol == "h2" {
				f.assertReuse(t, open, id, true)
				if got := f.tcpDials.Load(); got != 1 {
					t.Fatalf("HTTP/2 accepted %d connections, want 1", got)
				}
			} else if ups[0].conn == open.conn {
				t.Fatal("upload used the expired control connection")
			}
			transfer(t, target, local, []byte("download after upload"))
			f.client.Close()
			f.awaitClosed(t, ups[0].conn)
		})
	}
}

func TestSessionConnectionStopsOnGoAway(t *testing.T) {
	for _, protocol := range []string{"h2", "h3"} {
		t.Run(protocol, func(t *testing.T) {
			hook := captureHTTPTunLogs(t)
			f := newSessionTransportFixture(t, protocol, 0)
			local, target, open, id := f.open(t)
			transfer(t, target, local, []byte("download"))
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			shutdown := f.tcp.Config.Shutdown
			if protocol == "h3" {
				shutdown = f.h3.Shutdown
			}
			done := make(chan error, 1)
			go func() { done <- shutdown(ctx) }()
			requireClosedWithin(t, local, 2*time.Second)
			if err := awaitValue(t, done); err != nil {
				t.Fatal(err)
			}
			f.awaitClosed(t, open.conn)
			e := sessionLog(t, hook, "client", func(fields map[string]any) bool {
				return fields["sid_hash"] == sidDigest(id)
			})
			if e.Data["protocol"] != protocol || e.Data["conn_closing"] != true {
				t.Fatalf("connection state = %v", e.Data)
			}
			if e.Data["end_type"] == endGoAway && protocol == "h2" && e.Data["end_detail"] != "h2_no_error" ||
				protocol == "h3" && e.Data["end_type"] != endGoAway {
				t.Fatalf("connection cause = %v", e.Data)
			}
		})
	}
}

func TestHTTP2DoNotReuseRecordsClosingBeforeCancel(t *testing.T) {
	f := newSessionTransportFixture(t, "h2", 0)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	observation := f.client.reporter.begin()
	ctx = context.WithValue(ctx, observationKey{}, observation)
	c, closeConn, err := f.transport.newSessionClient(ctx, cancel, f.client.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeConn()
	c.Transport.(*http2.ClientConn).SetDoNotReuse()
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("connection watcher did not cancel the session")
	}
	observation.seal(sessionCause{stage: "session", kind: endNormal})
	v, _ := observation.report()
	if v.cause.kind != endConnClosing || v.cause.stage != "h2_connection" || !v.connClosing {
		t.Fatalf("cause=%+v, closing=%v", v.cause, v.connClosing)
	}
}

func TestPreferredQUICIPMatchesProbe(t *testing.T) {
	ipv4 := net.IPAddr{IP: net.IPv4(127, 0, 0, 1)}
	ipv6 := net.IPAddr{IP: net.IPv6loopback}
	for _, tc := range []struct {
		host string
		ips  []net.IPAddr
		want net.IPAddr
	}{
		{"example.test", []net.IPAddr{ipv6, ipv4}, ipv4},
		{"example.test", []net.IPAddr{ipv6}, ipv6},
		{"::1", []net.IPAddr{ipv4, ipv6}, ipv6},
	} {
		if got := preferredQUICIP(tc.host, tc.ips); !got.IP.Equal(tc.want.IP) {
			t.Errorf("%s resolved to %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestSessionHTTP3DialFailureFallsBackBeforeOpen(t *testing.T) {
	f := newSessionTransportFixture(t, "h3", 0)
	_ = f.h3.Close()
	local, target, open, _ := f.open(t)
	if _, ok := open.conn.(net.Conn); !ok {
		t.Fatal("open did not fall back to TCP")
	}
	transfer(t, local, target, []byte("fallback"))
	f.transport.mu.Lock()
	defer f.transport.mu.Unlock()
	if f.transport.useH3 || !time.Now().Before(f.transport.h3RetryAt) {
		t.Fatal("failed QUIC dial did not enter backoff")
	}
}

func TestSessionHTTP3CanceledDialPreservesSelection(t *testing.T) {
	f := newSessionTransportFixture(t, "h3", 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, closeConn, err := f.transport.newSessionClient(ctx, cancel, f.client.cfg)
	if closeConn != nil {
		closeConn()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	f.transport.mu.Lock()
	defer f.transport.mu.Unlock()
	if !f.transport.useH3 || !f.transport.h3RetryAt.IsZero() {
		t.Fatal("canceled dial changed HTTP/3 selection")
	}
}

func TestSessionClientCloseReleasesConnections(t *testing.T) {
	before := runtime.NumGoroutine()
	for _, protocol := range []string{"h1", "h2", "h3"} {
		t.Run(protocol, func(t *testing.T) {
			f := newSessionTransportFixture(t, protocol, 0)

			local, target, open, _ := f.open(t)
			if err := local.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			requireClosed(t, target)
			if err := target.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			requireClosed(t, local)
			f.awaitClosed(t, open.conn)

			localA, targetA, openA, _ := f.open(t)
			localB, targetB, openB, _ := f.open(t)
			transfer(t, localA, targetA, []byte("a"))
			transfer(t, localB, targetB, []byte("b"))
			f.client.Close()
			requireClosed(t, localA)
			requireClosed(t, localB)
			f.awaitClosed(t, openA.conn)
			f.awaitClosed(t, openB.conn)
			if protocol == "h3" {
				socket := f.transport.sessionQUIC.Conn
				if _, err := socket.WriteTo(nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("session UDP socket remained open: %v", err)
				}
			}
		})
	}
	waitForSessionCondition(t, "goroutines to exit", func() bool { return runtime.NumGoroutine() <= before+2 })
}

func TestHTTPTransportKeepAliveSettings(t *testing.T) {
	for _, sharing := range []string{"", "shared"} {
		c, err := NewClient(ClientConfig{
			Listen: "127.0.0.1:0", ServerURL: "https://example.test", TunnelPath: "/tun",
			Target: "target", ConnectionSharing: sharing, DialTimeout: time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		if sharing == "" && c.cfg.ConnectionSharing != "session" {
			t.Fatal("client must default to session connection sharing")
		}
		a := c.httpClient.Transport.(*adaptiveHTTPTransport)
		if a.h2.ReadIdleTimeout != 15*time.Second || a.h2.PingTimeout != 5*time.Second {
			t.Fatal("HTTP/2 keepalive timeouts are missing")
		}
		q := a.h3.(*http3.Transport).QUICConfig
		if q.HandshakeIdleTimeout != time.Second || q.KeepAlivePeriod != 15*time.Second || q.MaxIdleTimeout != 30*time.Second {
			t.Fatalf("unexpected QUIC timeouts: %+v", q)
		}
	}
}
