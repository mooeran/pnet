package httptun

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type blockingCloseListener struct {
	acceptError  <-chan struct{}
	closeStarted chan struct{}
	finishClose  <-chan struct{}
	closeCalls   atomic.Int32
}

func (l *blockingCloseListener) Accept() (net.Conn, error) {
	select {
	case <-l.acceptError:
		return nil, io.ErrUnexpectedEOF
	case <-l.closeStarted:
		return nil, net.ErrClosed
	}
}

func (l *blockingCloseListener) Close() error {
	if l.closeCalls.Add(1) == 1 {
		close(l.closeStarted)
	}
	<-l.finishClose
	return nil
}

func (l *blockingCloseListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestClientWaitsForListenerClose(t *testing.T) {
	for _, reason := range []string{"close", "parent canceled", "accept failed"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				acceptError, finishClose := make(chan struct{}), make(chan struct{})
				ln := &blockingCloseListener{
					acceptError: acceptError, closeStarted: make(chan struct{}), finishClose: finishClose,
				}
				c, err := NewClient(ClientConfig{
					Listen: "@test", ServerURL: "http://localhost", TunnelPath: "/tun", Target: "target",
					ListenFunc: func(addr string) (net.Listener, error) {
						if addr != "@test" {
							t.Fatalf("listener factory received %q", addr)
						}
						return ln, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(c.Close)
				defer func() {
					if finishClose != nil {
						close(finishClose)
					}
				}()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if err := c.Start(ctx); err != nil {
					t.Fatal(err)
				}
				switch reason {
				case "parent canceled":
					cancel()
				case "accept failed":
					close(acceptError)
				}
				if reason != "close" {
					synctest.Wait()
					if ln.closeCalls.Load() != 1 {
						t.Fatal("listener cleanup did not begin independently of Client.Close")
					}
				}
				closed := make(chan struct{})
				go func() {
					c.Close()
					close(closed)
				}()
				synctest.Wait()
				select {
				case <-closed:
					t.Fatal("Client.Close returned before listener cleanup finished")
				default:
				}
				close(finishClose)
				finishClose = nil
				<-closed
				if got := ln.closeCalls.Load(); got != 1 {
					t.Fatalf("listener Close called %d times, want 1", got)
				}
			})
		})
	}
}

func TestClientDefaultTCPListener(t *testing.T) {
	for _, address := range []string{":0", "127.0.0.1:", "[::1]:0"} {
		t.Run(address, func(t *testing.T) {
			if address == "[::1]:0" {
				probe, err := net.Listen("tcp", address)
				if err != nil {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				_ = probe.Close()
			}
			c, err := NewClient(ClientConfig{
				Listen: address, ServerURL: "http://localhost", TunnelPath: "/tun", Target: "target",
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(c.Close)
			if err := c.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			host, port, err := net.SplitHostPort(c.ListenAddr())
			if err != nil || port == "" || port == "0" {
				t.Fatalf("ListenAddr() = %q, want a bound TCP address", c.ListenAddr())
			}
			if address == "[::1]:0" && host != "::1" {
				t.Fatalf("ListenAddr() = %q, want IPv6 loopback", c.ListenAddr())
			}
		})
	}
}

func targetListener(t *testing.T) *net.TCPListener {
	t.Helper()
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := ln.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return ln
}

func localTunnel(t *testing.T, c *Client) *net.TCPConn {
	t.Helper()
	if err := c.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return dialLocalTunnel(t, c)
}

func dialLocalTunnel(t *testing.T, c *Client) *net.TCPConn {
	t.Helper()
	addr, err := net.ResolveTCPAddr("tcp", c.ListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	local, err := net.DialTCP("tcp", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = local.Close() })
	if err := local.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return local
}

func tcpSession(t *testing.T, cfg ServerConfig, wrap func(http.Handler) http.Handler) (*httptest.Server, *net.TCPListener) {
	t.Helper()
	ln := targetListener(t)
	cfg.TunnelPath, cfg.AllowTargets = "/tun", []string{ln.Addr().String()}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var handler http.Handler = s
	if wrap != nil {
		handler = wrap(handler)
	}
	h := httptest.NewServer(handler)
	t.Cleanup(h.Close)
	t.Cleanup(s.Close)
	return h, ln
}

func newTestClient(t *testing.T, h *httptest.Server, target string, maxUpload int) *Client {
	t.Helper()
	c, err := NewClient(ClientConfig{
		Listen: "127.0.0.1:0", ServerURL: h.URL, TunnelPath: "/tun", Target: target, RequestTimeout: time.Second, MaxUploadSize: maxUpload,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func acceptTarget(t *testing.T, ln *net.TCPListener) *net.TCPConn {
	t.Helper()
	target, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	if err := target.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return target
}

func transfer(t *testing.T, from io.Writer, to io.Reader, data []byte) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- writeAll(from, data) }()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(to, got); err != nil {
		t.Fatalf("read %d bytes: %v", len(data), err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("transferred %d different bytes", len(data))
	}
}

func bytePattern(size, seed int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte(i*31 + seed + i/251)
	}
	return out
}

func TestBidirectionalAcrossRotations(t *testing.T) {
	started := make(chan struct{}, 16)
	h, ln := tcpSession(t, ServerConfig{RotateInterval: 65 * time.Millisecond, MaxFrameSize: 8 << 10}, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/tun/down/") {
				select {
				case started <- struct{}{}:
				default:
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	c := newTestClient(t, h, ln.Addr().String(), 0)
	local := localTunnel(t, c)
	target := acceptTarget(t, ln)
	for i := range 4 {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("expected a scheduled GET")
		}
		transfer(t, local, target, bytePattern(130321, i))
		transfer(t, target, local, bytePattern(154251, i+70))
	}
	if err := local.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	requireClosed(t, target)
	if err := target.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	requireClosed(t, local)
}

func TestBothHalfCloseOrders(t *testing.T) {
	for _, order := range []string{"upload-first", "download-first"} {
		t.Run(order, func(t *testing.T) {
			h, ln := tcpSession(t, ServerConfig{RotateInterval: 40 * time.Millisecond}, nil)
			c := newTestClient(t, h, ln.Addr().String(), 0)
			local := localTunnel(t, c)
			target := acceptTarget(t, ln)
			if order == "upload-first" {
				transfer(t, local, target, []byte("request"))
				if err := local.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				requireClosed(t, target)
				transfer(t, target, local, bytePattern(1<<20, 39))
				if err := target.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				requireClosed(t, local)
			} else {
				transfer(t, target, local, []byte("early reply"))
				if err := target.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				requireClosed(t, local)
				// The upload may outlive many download rotation intervals.
				time.Sleep(100 * time.Millisecond)
				transfer(t, local, target, bytePattern(1<<20, 73))
				if err := local.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				requireClosed(t, target)
			}
		})
	}
}

func TestClientAbortsUnexpectedDownloadEnd(t *testing.T) {
	for _, ending := range []string{"no-rotate", "truncated-rotate", "rotate-with-truncated-response"} {
		t.Run(ending, func(t *testing.T) {
			var gets, closes atomic.Int32
			closed := make(chan struct{})
			h, ln := tcpSession(t, ServerConfig{}, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case strings.HasPrefix(r.URL.Path, "/tun/down/"):
						gets.Add(1)
						body := appendFrame(nil, FramePing, nil)
						if ending != "no-rotate" {
							body = appendFrame(body, FrameRotate, make([]byte, downTokenSize))
						}
						if ending == "truncated-rotate" {
							body = body[:len(body)-1]
						}
						if ending == "rotate-with-truncated-response" {
							w.Header().Set("Content-Length", "100")
						}
						_, _ = w.Write(body)
					case strings.HasPrefix(r.URL.Path, "/tun/close/"):
						closes.Add(1)
						next.ServeHTTP(w, r)
						close(closed)
					default:
						next.ServeHTTP(w, r)
					}
				})
			})
			c := newTestClient(t, h, ln.Addr().String(), 0)
			local, target := localTunnel(t, c), acceptTarget(t, ln)
			requireClosed(t, local)
			requireClosed(t, target)
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatal("client did not close the session")
			}
			c.Close()
			if gets.Load() != 1 || closes.Load() != 1 {
				t.Fatalf("got %d downloads and %d closes", gets.Load(), closes.Load())
			}
		})
	}
}

type discardACK struct{ http.ResponseWriter }

func (w discardACK) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w discardACK) Write(p []byte) (int, error) { return len(p), nil }
func (w discardACK) FlushError() error           { return nil }

func TestClientAbortsFailedUploadWithoutReplay(t *testing.T) {
	for _, failure := range []string{"lost", "non-200", "mismatch", "truncated"} {
		t.Run(failure, func(t *testing.T) {
			var posts atomic.Int32
			h, ln := tcpSession(t, ServerConfig{}, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if !strings.HasPrefix(r.URL.Path, "/tun/up/") {
						next.ServeHTTP(w, r)
						return
					}
					posts.Add(1)
					next.ServeHTTP(discardACK{w}, r)
					switch failure {
					case "non-200":
						w.WriteHeader(http.StatusBadGateway)
					case "mismatch":
						var seq [8]byte
						binary.BigEndian.PutUint64(seq[:], 2)
						_ = writeFrame(w, FrameACK, seq[:])
					case "truncated":
						_, _ = w.Write(appendFrame(nil, FrameACK, make([]byte, 8))[:8])
					}
				})
			})
			c := newTestClient(t, h, ln.Addr().String(), 0)
			local, target := localTunnel(t, c), acceptTarget(t, ln)
			transfer(t, local, target, []byte("write exactly once"))
			requireClosed(t, local)
			requireClosed(t, target)
			c.Close()
			if got := posts.Load(); got != 1 {
				t.Fatalf("got %d upload attempts", got)
			}
		})
	}
}

func TestClientUsesSmallerUploadLimit(t *testing.T) {
	for _, sizes := range [][2]int{{64 << 10, 128 << 10}, {128 << 10, 64 << 10}} {
		h, ln := tcpSession(t, ServerConfig{MaxUploadSize: sizes[0]}, func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/tun/up/") && (r.ContentLength < 0 || r.ContentLength > int64(min(sizes[0], sizes[1]))) {
					t.Errorf("wire body length %d exceeds agreed limit", r.ContentLength)
				}
				next.ServeHTTP(w, r)
			})
		})
		c := newTestClient(t, h, ln.Addr().String(), sizes[1])
		x, err := c.open(context.Background())
		if err != nil || x.uploadSize != min(sizes[0], sizes[1]) {
			t.Fatalf("sizes %v gave limit %d, %v", sizes, x.uploadSize, err)
		}
		c.closeSession(x)
		_ = acceptTarget(t, ln)
		local, target := localTunnel(t, c), acceptTarget(t, ln)
		transfer(t, local, target, bytePattern(440000, 123))
	}
}

func TestClientDownloadWatchdogClosesSilentSession(t *testing.T) {
	for _, stall := range []string{"before-headers", "partial-frame", "after-rotate"} {
		t.Run(stall, func(t *testing.T) {
			hook := captureHTTPTunLogs(t)
			abandoned := make(chan struct{})
			closed := make(chan int, 1)
			var gets atomic.Int32
			h, ln := tcpSession(t, ServerConfig{
				pingInterval: 35 * time.Millisecond,
				rotateGrace:  140 * time.Millisecond,
			}, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case strings.HasPrefix(r.URL.Path, "/tun/down/"):
						get := gets.Add(1)
						if stall == "after-rotate" && get == 1 {
							_ = writeFrame(w, FramePing, nil)
							_ = writeFrame(w, FrameRotate, make([]byte, downTokenSize))
							return
						}
						if stall == "partial-frame" {
							_ = writeFrame(w, FramePing, nil)
							frame := appendFrame(nil, FrameData, []byte("incomplete"))
							_, _ = w.Write(frame[:len(frame)-1])
							_ = http.NewResponseController(w).Flush()
						}
						<-r.Context().Done()
						close(abandoned)
					case strings.HasPrefix(r.URL.Path, "/tun/close/"):
						status := httptest.NewRecorder()
						next.ServeHTTP(status, r)
						w.WriteHeader(status.Code)
						closed <- status.Code
					default:
						next.ServeHTTP(w, r)
					}
				})
			})
			c := newTestClient(t, h, ln.Addr().String(), 0)
			local, target := localTunnel(t, c), acceptTarget(t, ln)
			requireClosed(t, local)
			requireClosed(t, target)
			select {
			case <-abandoned:
			case <-time.After(time.Second):
				t.Fatal("watchdog left the silent GET in flight")
			}
			select {
			case status := <-closed:
				if status != http.StatusOK {
					t.Fatalf("expected authenticated close, got %d", status)
				}
			case <-time.After(time.Second):
				t.Fatal("watchdog did not send a close request")
			}
			want := int32(1)
			if stall == "after-rotate" {
				want = 2
			}
			if got := gets.Load(); got != want {
				t.Fatalf("got %d GETs, want %d", got, want)
			}
			e := sessionLog(t, hook, "client", nil)
			if e.Data["first_stage"] != "down_watchdog" || e.Data["end_type"] != endTimeout || e.Data["close_status"] != http.StatusOK {
				t.Fatalf("watchdog cause = %v", e.Data)
			}
		})
	}
}

func TestClientDownloadWatchdogResetsOnPing(t *testing.T) {
	const ping = 85 * time.Millisecond
	h, ln := tcpSession(t, ServerConfig{pingInterval: ping}, nil)
	c := newTestClient(t, h, ln.Addr().String(), 0)
	local, target := localTunnel(t, c), acceptTarget(t, ln)
	transfer(t, target, local, []byte("started"))
	time.Sleep(5 * ping)
	transfer(t, target, local, []byte("kept alive by PINGs"))
}

func TestClientDownloadWatchdogAllowsRotationGrace(t *testing.T) {
	const ping = 75 * time.Millisecond
	ready := make(chan struct{})
	var gets atomic.Int32
	h, ln := tcpSession(t, ServerConfig{
		pingInterval:   ping,
		RotateInterval: 120 * time.Millisecond,
		rotateGrace:    650 * time.Millisecond,
	}, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/tun/down/") && gets.Add(1) == 2 {
				select {
				case <-r.Context().Done():
					return
				case <-time.After(4 * ping):
				}
				close(ready)
			}
			next.ServeHTTP(w, r)
		})
	})
	c := newTestClient(t, h, ln.Addr().String(), 0)
	local, target := localTunnel(t, c), acceptTarget(t, ln)
	transfer(t, target, local, []byte("before rotation"))
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("watchdog interrupted a GET within the rotation grace")
	}
	transfer(t, target, local, []byte("after rotation grace"))
}

func TestClientClosesSessionExceptOnNotFound(t *testing.T) {
	for _, direction := range []string{"down", "up"} {
		for _, status := range []int{http.StatusNotFound, http.StatusConflict} {
			t.Run(direction+"/"+http.StatusText(status), func(t *testing.T) {
				var closes atomic.Int32
				h, ln := tcpSession(t, ServerConfig{}, func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						switch {
						case strings.HasPrefix(r.URL.Path, "/tun/"+direction+"/"):
							w.WriteHeader(status)
						case strings.HasPrefix(r.URL.Path, "/tun/close/"):
							closes.Add(1)
							next.ServeHTTP(w, r)
						default:
							next.ServeHTTP(w, r)
						}
					})
				})
				c := newTestClient(t, h, ln.Addr().String(), 0)
				local := localTunnel(t, c)
				if direction == "up" {
					_, _ = local.Write([]byte("trigger upload"))
				}
				if _, err := local.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("local connection didn't close: %v", err)
				}
				c.Close()
				want := int32(1)
				if status == http.StatusNotFound {
					want = 0
				}
				if got := closes.Load(); got != want {
					t.Fatalf("close requests = %d, want %d", got, want)
				}
			})
		}
	}
}

type closeResponse struct {
	ctx    context.Context
	stall  bool
	read   int
	closed bool
}

func (r *closeResponse) Read(p []byte) (int, error) {
	if r.stall {
		<-r.ctx.Done()
		return 0, r.ctx.Err()
	}
	r.read += len(p)
	return len(p), nil
}

func (r *closeResponse) Close() error {
	r.closed = true
	return nil
}

func TestCloseSessionDeadlineAndBoundedDrain(t *testing.T) {
	for _, requestTimeout := range []time.Duration{time.Millisecond, time.Minute} {
		t.Run(requestTimeout.String(), func(t *testing.T) {
			body := &closeResponse{stall: requestTimeout == time.Minute}
			c := &clientRequests{
				cfg: ClientConfig{ServerURL: "http://example.test", TunnelPath: "/tun", RequestTimeout: requestTimeout},
				httpClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					deadline, ok := r.Context().Deadline()
					if remaining := time.Until(deadline); !ok || remaining < 2500*time.Millisecond || remaining > 3*time.Second {
						t.Fatalf("close timeout = %v, want 3s", remaining)
					}
					body.ctx = r.Context()
					return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
				})},
			}
			start := time.Now()
			c.closeSession(clientSession{id: "test", secret: make([]byte, secretSize)})
			if !body.closed {
				t.Fatal("close response body left open")
			}
			if body.stall {
				if elapsed := time.Since(start); elapsed < 2500*time.Millisecond || elapsed > 4*time.Second {
					t.Fatalf("stalled close took %v, want about 3s", elapsed)
				}
			} else if body.read != controlBodyLimit {
				t.Fatalf("drained %d bytes, want %d", body.read, controlBodyLimit)
			}
		})
	}
}
