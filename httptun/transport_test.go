package httptun

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func TestClientHTTP3AndHTTP11Fallback(t *testing.T) {
	for _, want := range []int{1, 3} {
		t.Run(strconv.Itoa(want), func(t *testing.T) {
			ln := targetListener(t)
			s, err := NewServer(ServerConfig{
				TunnelPath: "/tun", AllowTargets: []string{ln.Addr().String()},
			})
			if err != nil {
				t.Fatal(err)
			}
			var openProto atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/tun/open" && r.Method == http.MethodPost {
					openProto.Store(int32(r.ProtoMajor))
				}
				s.ServeHTTP(w, r)
			})
			h := httptest.NewTLSServer(handler)
			t.Cleanup(h.Close)
			t.Cleanup(s.Close)
			if want == 3 {
				pc, err := net.ListenPacket("udp", strings.TrimPrefix(h.URL, "https://"))
				if err != nil {
					t.Fatal(err)
				}
				server := &http3.Server{TLSConfig: h.TLS, Handler: handler}
				t.Cleanup(func() { _ = server.Close(); _ = pc.Close() })
				go func() { _ = server.Serve(pc) }()
			}
			c, err := NewClient(ClientConfig{
				Listen: "127.0.0.1:0", ServerURL: h.URL, TunnelPath: "/tun", Target: ln.Addr().String(),
				DialTimeout: 150 * time.Millisecond, RequestTimeout: time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			adaptive := c.httpClient.Transport.(*adaptiveHTTPTransport)
			testTLS := h.Client().Transport.(*http.Transport).TLSClientConfig
			adaptive.h1.TLSClientConfig = testTLS.Clone()
			adaptive.h1Down.TLSClientConfig = testTLS.Clone()
			adaptive.h3.TLSClientConfig = testTLS.Clone()
			local, target := localTunnel(t, c), acceptTarget(t, ln)
			transfer(t, local, target, []byte("upload"))
			transfer(t, target, local, []byte("download"))
			if got := openProto.Load(); got != int32(want) {
				t.Fatalf("open used HTTP/%d, want HTTP/%d", got, want)
			}
		})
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
