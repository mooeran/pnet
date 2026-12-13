package httptun

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func tlsTestClient(t *testing.T, h *httptest.Server, target string, enableH3 bool, sharing string) (*Client, *adaptiveHTTPTransport) {
	t.Helper()
	c, err := NewClient(ClientConfig{
		Listen: "127.0.0.1:0", ServerURL: h.URL, TunnelPath: "/tun", Target: target,
		DialTimeout: 8 * time.Second, RequestTimeout: 2 * time.Second, EnableHTTP3: &enableH3, ConnectionSharing: sharing,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	a := c.httpClient.Transport.(*adaptiveHTTPTransport)
	serverTLS := h.Client().Transport.(*http.Transport).TLSClientConfig
	if serverTLS != nil {
		a.base.TLSClientConfig.RootCAs = serverTLS.RootCAs
		a.down.TLSClientConfig.RootCAs = serverTLS.RootCAs
	}
	if h3, ok := a.h3.(*http3.Transport); ok {
		h3.TLSClientConfig = serverTLS.Clone()
	}
	return c, a
}

func TestClientUsesHTTP3AfterProbe(t *testing.T) {
	ln := targetListener(t)
	s, err := NewServer(ServerConfig{TunnelPath: "/tun", AllowTargets: []string{ln.Addr().String()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	var openProto atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tun/open" && r.Method == http.MethodPost {
			openProto.Store(int32(r.ProtoMajor))
		}
		s.ServeHTTP(w, r)
	})
	h := httptest.NewTLSServer(handler)
	t.Cleanup(h.Close)
	pc, err := net.ListenPacket("udp", strings.TrimPrefix(h.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{TLSConfig: h.TLS, Handler: handler}
	t.Cleanup(func() { _ = server.Close(); _ = pc.Close() })
	go func() { _ = server.Serve(pc) }()

	c, a := tlsTestClient(t, h, ln.Addr().String(), true, "shared")
	x, err := c.open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := openProto.Load(); got != 1 {
		t.Fatalf("first open used HTTP/%d, want HTTP/1", got)
	}
	a.probeWG.Wait()
	_ = acceptTarget(t, ln)
	c.closeSession(x)
	local, target := localTunnel(t, c), acceptTarget(t, ln)
	transfer(t, local, target, []byte("upload"))
	transfer(t, target, local, []byte("download"))
	if got := openProto.Load(); got != 3 {
		t.Fatalf("open used HTTP/%d, want HTTP/3", got)
	}
}

type observedHTTP3 struct {
	http3Transport
	probes  atomic.Int32
	closes  atomic.Int32
	stopped chan struct{}
}

func (o *observedHTTP3) RoundTrip(req *http.Request) (*http.Response, error) {
	o.probes.Add(1)
	defer close(o.stopped)
	return o.http3Transport.RoundTrip(req)
}

func (o *observedHTTP3) Close() error {
	o.closes.Add(1)
	return o.http3Transport.Close()
}

func TestHTTP3ProbeDoesNotBlockOpenAndCloses(t *testing.T) {
	ln := targetListener(t)
	s, err := NewServer(ServerConfig{TunnelPath: "/tun", AllowTargets: []string{ln.Addr().String()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	var opens atomic.Int32
	h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 1 && r.URL.Path == "/tun/open" {
			opens.Add(1)
		}
		s.ServeHTTP(w, r)
	}))
	t.Cleanup(h.Close)
	pc, err := net.ListenPacket("udp", strings.TrimPrefix(h.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	c, a := tlsTestClient(t, h, ln.Addr().String(), true, "shared")
	o := &observedHTTP3{http3Transport: a.h3, stopped: make(chan struct{})}
	a.h3 = o

	// The bound UDP socket receives the QUIC Initial but never answers.
	var pending sync.WaitGroup
	for range 3 {
		pending.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			x, err := c.open(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			c.closeSession(x)
		})
	}
	pending.Wait()
	_ = pc.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := pc.ReadFrom(make([]byte, 1500)); err != nil {
		t.Fatalf("probe didn't reach UDP socket: %v", err)
	}
	if opens.Load() != 3 || o.probes.Load() != 1 {
		t.Fatalf("TCP opens = %d, H3 probes = %d", opens.Load(), o.probes.Load())
	}
	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close waited for probe timeout")
	}
	select {
	case <-o.stopped:
	default:
		t.Fatal("Close returned with a probe still running")
	}
	c.Close()
	if o.closes.Load() != 1 {
		t.Fatalf("H3 Close called %d times", o.closes.Load())
	}
}

type roundTripErrorHTTP3 struct{ http3Transport }

func (roundTripErrorHTTP3) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("HTTP/3 unavailable")
}

type failingProbeHTTP3 struct {
	http3Transport
	probes int
}

func (p *failingProbeHTTP3) RoundTrip(*http.Request) (*http.Response, error) {
	p.probes++
	return nil, errors.New("HTTP/3 unavailable")
}

func TestHTTP3ProbeRetriesAfterBackoff(t *testing.T) {
	h := httptest.NewTLSServer(http.NotFoundHandler())
	defer h.Close()
	c, a := tlsTestClient(t, h, "target", true, "shared")
	probe := &failingProbeHTTP3{http3Transport: a.h3}
	a.h3 = probe
	open := func(wantProbes int, wantBackoff time.Duration) {
		t.Helper()
		resp, err := c.post(t.Context(), "/open", "application/json", []byte("{}"))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		a.probeWG.Wait()
		if resp.ProtoMajor != 1 || a.useH3 || probe.probes != wantProbes ||
			a.h3Backoff != wantBackoff || !time.Now().Before(a.h3RetryAt) {
			t.Fatalf("HTTP/%d, H3=%t, %d probes, %v backoff", resp.ProtoMajor, a.useH3, probe.probes, a.h3Backoff)
		}
	}
	open(1, http3RetryInitial)
	open(1, http3RetryInitial)
	a.h3RetryAt = time.Now().Add(-time.Second)
	open(2, 2*http3RetryInitial)
}

func TestRequestCancellationPreservesTransportSelection(t *testing.T) {
	h := httptest.NewTLSServer(http.NotFoundHandler())
	defer h.Close()
	for _, useH3 := range []bool{true, false} {
		t.Run(strconv.FormatBool(useH3), func(t *testing.T) {
			c, a := tlsTestClient(t, h, "target", true, "shared")
			a.h3 = roundTripErrorHTTP3{a.h3}
			a.useH3 = useH3
			retryAt := time.Now().Add(time.Minute)
			a.h3RetryAt = retryAt
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := c.post(ctx, "/open", "application/json", []byte("{}")); !errors.Is(err, context.Canceled) {
				t.Fatalf("got %v, want cancellation error", err)
			}
			if a.useH3 != useH3 || a.h3RetryAt != retryAt {
				t.Fatal("request cancellation changed H3 selection or retry time")
			}
		})
	}
}

func TestDownloadConnectionReuseDependsOnALPN(t *testing.T) {
	for _, protocol := range []string{"h2", "h1", "http"} {
		t.Run(protocol, func(t *testing.T) {
			ln := targetListener(t)
			s, err := NewServer(ServerConfig{
				TunnelPath: "/tun", AllowTargets: []string{ln.Addr().String()}, RotateInterval: 60 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			type request struct {
				conn  string
				proto int
			}
			opened, downs, ups := make(chan request, 1), make(chan request, 8), make(chan request, 8)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got := request{r.RemoteAddr, r.ProtoMajor}
				switch {
				case r.URL.Path == "/tun/open":
					opened <- got
				case strings.HasPrefix(r.URL.Path, "/tun/down/"):
					select {
					case downs <- got:
					default:
					}
				case strings.HasPrefix(r.URL.Path, "/tun/up/"):
					ups <- got
				}
				s.ServeHTTP(w, r)
			})
			h := httptest.NewUnstartedServer(handler)
			t.Cleanup(h.Close)
			var connections atomic.Int32
			h.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			var c *Client
			if protocol == "http" {
				h.Start()
				var err error
				c, err = NewClient(ClientConfig{
					Listen: "127.0.0.1:0", ServerURL: h.URL, TunnelPath: "/tun",
					Target: ln.Addr().String(), ConnectionSharing: "shared",
				})
				if err != nil {
					t.Fatal(err)
				}
			} else {
				h.EnableHTTP2 = protocol == "h2"
				h.StartTLS()
				c, _ = tlsTestClient(t, h, ln.Addr().String(), false, "shared")
			}
			local, target := localTunnel(t, c), acceptTarget(t, ln)
			transfer(t, target, local, []byte("down"))
			transfer(t, local, target, []byte("up"))
			open, up, first, second := awaitValue(t, opened), awaitValue(t, ups), awaitValue(t, downs), awaitValue(t, downs)
			if protocol == "h2" {
				for _, got := range []request{open, up, first, second} {
					if got.proto != 2 || got.conn != open.conn {
						t.Fatalf("requests used different connections or protocols: %v", []request{open, up, first, second})
					}
				}
				if got := connections.Load(); got != 1 {
					t.Fatalf("HTTP/2 opened %d TLS connections across rotation, want 1", got)
				}
			} else if first.proto != 1 || second.proto != 1 ||
				first.conn == second.conn || first.conn == open.conn || second.conn == up.conn {
				t.Fatalf("HTTP/1 down reused a connection: %v", []request{open, up, first, second})
			}
		})
	}
}

func TestDownloadNegotiatesHTTP2WhenPoolIsEmpty(t *testing.T) {
	addresses := make(chan string, 2)
	h := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("got %s, want HTTP/2", r.Proto)
		}
		addresses <- r.RemoteAddr
		w.WriteHeader(http.StatusNoContent)
	}))
	h.EnableHTTP2 = true
	h.StartTLS()
	t.Cleanup(h.Close)
	c, _ := tlsTestClient(t, h, "target", false, "shared")
	resp, err := c.httpClient.Get(c.endpoint("/down/example/token"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	resp, err = c.post(t.Context(), "/up/example/1", "application/octet-stream", []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if a, b := awaitValue(t, addresses), awaitValue(t, addresses); a != b {
		t.Fatalf("download and upload used different TLS connections: %s and %s", a, b)
	}
}

func awaitValue[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for test event")
		var zero T
		return zero
	}
}

func TestClientShortTimeoutDoesNotApplyToDown(t *testing.T) {
	h, ln := tcpSession(t, ServerConfig{}, nil)
	c := newTestClient(t, h, ln.Addr().String(), 0)
	c.cfg.RequestTimeout = 150 * time.Millisecond
	local, target := localTunnel(t, c), acceptTarget(t, ln)
	transfer(t, target, local, []byte("started"))
	time.Sleep(2 * c.cfg.RequestTimeout)
	transfer(t, target, local, []byte("download still active"))
}
