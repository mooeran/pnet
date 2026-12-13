package httptun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type dialFunc func(context.Context, string, string) (net.Conn, error)

func (f dialFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

type readCounter struct {
	net.Conn
	reads atomic.Int64
}

func (c *readCounter) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.Conn.Read(p)
}

func pipeServer(t *testing.T, cfg ServerConfig) (*httptest.Server, *readCounter, net.Conn) {
	t.Helper()
	inside, target := net.Pipe()
	c := &readCounter{Conn: inside}
	cfg.TunnelPath, cfg.AllowTargets = "/tun", []string{"target"}
	cfg.Dialer = dialFunc(func(context.Context, string, string) (net.Conn, error) { return c, nil })
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(s)
	t.Cleanup(h.Close)
	t.Cleanup(s.Close)
	t.Cleanup(func() { _ = target.Close() })
	return h, c, target
}

func openRaw(t *testing.T, h *httptest.Server, target, auth string) OpenResponse {
	t.Helper()
	payload, err := json.Marshal(OpenRequest{Target: target, AuthToken: auth})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Client().Post(h.URL+"/tun/open", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("open status %d", resp.StatusCode)
	}
	var opened OpenResponse
	if err := json.NewDecoder(resp.Body).Decode(&opened); err != nil {
		t.Fatal(err)
	}
	return opened
}

func downRaw(t *testing.T, h *httptest.Server, x OpenResponse, token string, ctx context.Context) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.URL+"/tun/down/"+x.SessionID+"/"+token, nil)
	if err != nil {
		t.Fatal("invalid test download endpoint")
	}
	resp, err := h.Client().Do(req)
	if err != nil {
		t.Fatal("test download request failed")
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func postRaw(t *testing.T, h *httptest.Server, path string, body []byte, status int) {
	t.Helper()
	resp, err := h.Client().Post(h.URL+"/tun"+path, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != status {
		t.Fatalf("got %d, want %d", resp.StatusCode, status)
	}
}

func authBody(t *testing.T, x OpenResponse) []byte {
	t.Helper()
	secret, err := tokenEncoding.DecodeString(x.SessionSecret)
	if err != nil || len(secret) != secretSize {
		t.Fatal("invalid test session secret")
	}
	return appendFrame(nil, FrameAuth, secret)
}

func requireFrame(t *testing.T, r io.Reader, typ FrameType) []byte {
	t.Helper()
	f, err := readFrame(r, defaultFrameSize, typ)
	if err != nil {
		t.Fatalf("read frame %d: %v", typ, err)
	}
	return f.Payload
}

func requireClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	requireClosedWithin(t, conn, time.Second)
}

func requireClosedWithin(t *testing.T, conn net.Conn, timeout time.Duration) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var b [1]byte
	n, err := conn.Read(b[:])
	if n != 0 || (err != io.EOF && !errors.Is(err, net.ErrClosed)) {
		t.Fatalf("expected closed connection, read %d bytes with %v", n, err)
	}
}

func TestDownRotationPausesTarget(t *testing.T) {
	h, counted, target := pipeServer(t, ServerConfig{RotateInterval: 40 * time.Millisecond, rotateGrace: time.Second})
	x := openRaw(t, h, "target", "")
	get := downRaw(t, h, x, x.DownToken, t.Context())
	if get.StatusCode != http.StatusOK || get.ContentLength != -1 ||
		get.Header.Get("Content-Type") != "application/octet-stream" ||
		get.Header.Get("Cache-Control") != "no-store, no-transform" ||
		get.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("unexpected download response status or framing: %d, %v", get.StatusCode, get.Header)
	}
	requireFrame(t, get.Body, FramePing)
	next := requireFrame(t, get.Body, FrameRotate)
	if !bodyEnded(get.Body) || counted.reads.Load() == 0 {
		t.Fatal("expected normal rotation after reading target")
	}
	for _, token := range []string{"bad", x.DownToken} {
		if status := downRaw(t, h, x, token, t.Context()).StatusCode; status != http.StatusConflict {
			t.Fatalf("invalid rotation token status %d", status)
		}
	}
	frozen := counted.reads.Load()
	_ = target.SetWriteDeadline(time.Now().Add(35 * time.Millisecond))
	if n, err := target.Write([]byte("paused")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("target write during rotation: %d, %v", n, err)
	}
	if n := counted.reads.Load(); n != frozen {
		t.Fatalf("target reads during rotation: %d", n-frozen)
	}
	get = downRaw(t, h, x, tokenEncoding.EncodeToString(next), t.Context())
	requireFrame(t, get.Body, FramePing)
	_ = target.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := target.Write([]byte("resumed")); err != nil {
		t.Fatal(err)
	}
	if got := string(requireFrame(t, get.Body, FrameData)); got != "resumed" {
		t.Fatalf("got %q", got)
	}
}

func TestDownRejectsInvalidBinding(t *testing.T) {
	for _, scenario := range []string{"repeated", "wrong-during-grace", "grace", "bind-timeout"} {
		t.Run(scenario, func(t *testing.T) {
			cfg := ServerConfig{RotateInterval: 30 * time.Millisecond, rotateGrace: 250 * time.Millisecond}
			if scenario == "repeated" {
				cfg.RotateInterval = time.Second
			}
			if scenario == "bind-timeout" {
				cfg.bindTimeout = 40 * time.Millisecond
			}
			h, _, target := pipeServer(t, cfg)
			x := openRaw(t, h, "target", "")
			if scenario != "bind-timeout" {
				resp := downRaw(t, h, x, x.DownToken, t.Context())
				requireFrame(t, resp.Body, FramePing)
				switch scenario {
				case "repeated":
					if status := downRaw(t, h, x, x.DownToken, t.Context()).StatusCode; status != http.StatusConflict {
						t.Fatalf("repeated token status %d", status)
					}
				case "grace", "wrong-during-grace":
					requireFrame(t, resp.Body, FrameRotate)
					if !bodyEnded(resp.Body) {
						t.Fatal("old response did not end normally")
					}
					if scenario == "wrong-during-grace" {
						if status := downRaw(t, h, x, "bad", t.Context()).StatusCode; status != http.StatusConflict {
							t.Fatalf("invalid rotation token status %d", status)
						}
					}
				}
			}
			requireClosed(t, target)
			postRaw(t, h, "/close/"+x.SessionID, nil, http.StatusNotFound)
		})
	}
}

func TestWrongDownloadTokenDoesNotCloseSession(t *testing.T) {
	for _, state := range []string{"waiting", "active", "finished"} {
		t.Run(state, func(t *testing.T) {
			h, ln := tcpSession(t, ServerConfig{}, nil)
			c := newTestClient(t, h, ln.Addr().String(), 0)
			x := openRaw(t, h, ln.Addr().String(), "")
			target := acceptTarget(t, ln)
			expectRejected := func() {
				t.Helper()
				bogus := tokenEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, downTokenSize))
				if status := downRaw(t, h, x, bogus, t.Context()).StatusCode; status != http.StatusConflict {
					t.Fatalf("wrong token status %d", status)
				}
			}
			if state == "waiting" {
				expectRejected()
			}
			resp := downRaw(t, h, x, x.DownToken, t.Context())
			requireFrame(t, resp.Body, FramePing)
			if state == "active" {
				expectRejected()
			}
			if _, err := io.WriteString(target, "download survives"); err != nil {
				t.Fatal(err)
			}
			if got := string(requireFrame(t, resp.Body, FrameData)); got != "download survives" {
				t.Fatalf("download received %q", got)
			}
			if state == "finished" {
				if err := target.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				requireFrame(t, resp.Body, FrameFIN)
				if !bodyEnded(resp.Body) {
					t.Fatal("download did not end cleanly")
				}
				expectRejected()
			}
			clientState := clientSession{id: x.SessionID}
			const uploaded = "upload survives"
			var body uploadBuffer
			body.append(appendFrame(authBody(t, x), FrameData, []byte(uploaded)), minUploadSize)
			if err := c.sendUpload(t.Context(), clientState, 1, &body); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(uploaded))
			if _, err := io.ReadFull(target, got); err != nil || string(got) != uploaded {
				t.Fatalf("upload received %q, %v", got, err)
			}
		})
	}
}

func TestCloseAndCancelInterruptIdleDownload(t *testing.T) {
	for _, method := range []string{"close", "cancel"} {
		t.Run(method, func(t *testing.T) {
			h, _, target := pipeServer(t, ServerConfig{})
			x := openRaw(t, h, "target", "")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			resp := downRaw(t, h, x, x.DownToken, ctx)
			requireFrame(t, resp.Body, FramePing)
			if method == "cancel" {
				cancel()
			} else {
				body := appendFrame(authBody(t, x), FrameRST, nil)
				postRaw(t, h, "/close/"+x.SessionID, body, http.StatusOK)
			}
			requireClosed(t, target)
			if _, err := readFrame(resp.Body, defaultFrameSize, FrameFIN); err == nil {
				t.Fatal("aborted download reported a FIN")
			}
			postRaw(t, h, "/close/"+x.SessionID, nil, http.StatusNotFound)
		})
	}
}

func TestAuthAndUploadValidation(t *testing.T) {
	t.Run("auth", func(t *testing.T) {
		h, _, target := pipeServer(t, ServerConfig{AuthToken: "test-token"})
		postRaw(t, h, "/open", []byte(`{"auth_token":"wrong","target":"target"}`), http.StatusUnauthorized)
		x := openRaw(t, h, "target", "test-token")
		postRaw(t, h, "/up/"+x.SessionID+"/1", appendFrame(nil, FrameData, []byte("unauthenticated")), http.StatusUnauthorized)
		postRaw(t, h, "/close/"+x.SessionID, appendFrame(nil, FrameRST, nil), http.StatusUnauthorized)
		_ = target.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		var b [1]byte
		if n, err := target.Read(b[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("unauthenticated request touched target: %d, %v", n, err)
		}
		postRaw(t, h, "/close/"+x.SessionID, appendFrame(authBody(t, x), FrameRST, nil), http.StatusOK)
		requireClosed(t, target)
	})
	for _, scenario := range []string{"jump", "repeat", "oversized", "invalid-tail", "truncated-frame"} {
		t.Run(scenario, func(t *testing.T) {
			h, _, target := pipeServer(t, ServerConfig{MaxUploadSize: minUploadSize})
			x := openRaw(t, h, "target", "")
			body := appendFrame(authBody(t, x), FrameData, []byte("data"))
			path, status := "/up/"+x.SessionID+"/1", http.StatusBadRequest
			switch scenario {
			case "jump":
				path, status = "/up/"+x.SessionID+"/2", http.StatusConflict
			case "repeat":
				read := make(chan string, 1)
				go func() {
					p := make([]byte, 4)
					_, _ = io.ReadFull(target, p)
					read <- string(p)
				}()
				postRaw(t, h, path, body, http.StatusOK)
				if got := <-read; got != "data" {
					t.Fatalf("target got %q", got)
				}
				status = http.StatusConflict
			case "oversized":
				body = appendFrame(authBody(t, x), FrameData, make([]byte, minUploadSize))
				status = http.StatusRequestEntityTooLarge
			case "invalid-tail":
				body = appendFrame(body, FramePing, nil)
			case "truncated-frame":
				body = appendFrame(body, FrameData, []byte("truncated"))
				body = body[:len(body)-1]
			}
			postRaw(t, h, path, body, status)
			requireClosed(t, target)
			postRaw(t, h, "/close/"+x.SessionID, nil, http.StatusNotFound)
		})
	}
}

func TestIdleUsesDataInsteadOfPingOrRotate(t *testing.T) {
	const idle = 240 * time.Millisecond
	h, _, target := pipeServer(t, ServerConfig{SessionIdleTimeout: idle, RotateInterval: 70 * time.Millisecond, pingInterval: 20 * time.Millisecond})
	x := openRaw(t, h, "target", "")
	token := x.DownToken
	start := time.Now()
	pings, rotations := 0, 0
	for {
		resp := downRaw(t, h, x, token, t.Context())
		if resp.StatusCode == http.StatusNotFound {
			break
		}
		for {
			f, err := readFrame(resp.Body, defaultFrameSize, FramePing, FrameRotate)
			if err != nil {
				break
			}
			if f.Type == FramePing {
				pings++
			} else {
				rotations++
				token = tokenEncoding.EncodeToString(f.Payload)
				break
			}
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if time.Since(start) > 3*idle {
			t.Fatal("control frames kept session alive")
		}
	}
	if pings <= rotations || rotations < 2 || time.Since(start) < idle-30*time.Millisecond {
		t.Fatalf("unexpected idle behavior: %d PINGs, %d rotations, %s elapsed", pings, rotations, time.Since(start))
	}
	requireClosed(t, target)
}

func TestUploadTruncatedHTTPBody(t *testing.T) {
	h, _, target := pipeServer(t, ServerConfig{})
	x := openRaw(t, h, "target", "")
	conn, err := net.Dial("tcp", strings.TrimPrefix(h.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	body := appendFrame(authBody(t, x), FrameData, []byte("complete frame in incomplete HTTP body"))
	header := "POST /tun/up/" + x.SessionID + "/1 HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n"
	if _, err := io.WriteString(conn, header); err != nil {
		t.Fatal(err)
	}
	// End the TCP request before the terminating HTTP chunk.
	if err := writeChunk(conn, body); err != nil {
		t.Fatal(err)
	}
	if err := closeWrite(conn); err != nil {
		t.Fatal(err)
	}
	requireClosed(t, target)
	postRaw(t, h, "/close/"+x.SessionID, nil, http.StatusNotFound)
}

func writeChunk(w io.Writer, body []byte) error {
	_, err := fmt.Fprintf(w, "%x\r\n%s\r\n", len(body), body)
	return err
}

func TestDataExtendsIdleDeadline(t *testing.T) {
	const idle = 350 * time.Millisecond
	h, ln := tcpSession(t, ServerConfig{SessionIdleTimeout: idle}, nil)
	c := newTestClient(t, h, ln.Addr().String(), 0)
	local, target := localTunnel(t, c), acceptTarget(t, ln)

	transfer(t, target, local, []byte("start"))
	time.Sleep(2 * idle / 3)
	transfer(t, local, target, []byte("upload refresh"))
	time.Sleep(2 * idle / 3)
	transfer(t, target, local, []byte("download refresh"))
	time.Sleep(2 * idle / 3)
	transfer(t, local, target, []byte("still open"))
	requireClosed(t, target)
	requireClosed(t, local)
}

func TestServerUploadTimeoutClosesStalledSession(t *testing.T) {
	const timeout = 80 * time.Millisecond
	h, _, target := pipeServer(t, ServerConfig{UploadTimeout: timeout})
	x := openRaw(t, h, "target", "")
	conn, err := net.Dial("tcp", strings.TrimPrefix(h.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	body := authBody(t, x)
	header := fmt.Sprintf("POST /tun/up/%s/1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: %d\r\n\r\n",
		x.SessionID, len(body)+HeaderSize+1)
	start := time.Now()
	if _, err := conn.Write(append([]byte(header), body...)); err != nil {
		t.Fatal(err)
	}
	// Keep the request socket open without supplying the rest of the body.
	// If the configured deadline isn't applied, the target stays open.
	if err := target.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := target.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("target received %d bytes and %v, want EOF", n, err)
	}
	if elapsed := time.Since(start); elapsed < timeout/2 {
		t.Fatalf("server timed out too early: %v", elapsed)
	}
	postRaw(t, h, "/close/"+x.SessionID, nil, http.StatusNotFound)
}
