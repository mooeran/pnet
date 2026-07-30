package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"pnet/config"

	"github.com/gorilla/websocket"
	"golang.org/x/net/http2"
)

func TestReverseProxy_PathRewriteAndHostMatch(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Got-Path", r.URL.Path)
		w.Header().Set("X-Got-Host", r.Host)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(backend.Close)

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend url: %v", err)
	}

	svc, err := startReverseProxy(context.Background(), config.ReverseProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: map[string][]config.ReverseRouteConfig{
			"*": {
				{Path: "^/api/(.*)$", Target: "/$1", Backends: []string{backendURL.Host}},
			},
			"~^.*\\.example\\.com$": {
				{Path: "^/rx/(.*)$", Target: "/regex/$1", Backends: []string{backendURL.Host}},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("start reverse proxy: %v", err)
	}
	t.Cleanup(svc.close)

	client := &http.Client{Timeout: 3 * time.Second}

	resp, err := client.Get("http://" + svc.ln.Addr().String() + "/api/hello")
	if err != nil {
		t.Fatalf("request wildcard route: %v", err)
	}
	if got := resp.Header.Get("X-Got-Path"); got != "/hello" {
		_ = resp.Body.Close()
		t.Fatalf("wildcard route path = %q, want /hello", got)
	}
	_ = resp.Body.Close()

	req, err := http.NewRequest(http.MethodGet, "http://"+svc.ln.Addr().String()+"/rx/item", nil)
	if err != nil {
		t.Fatalf("build regex-host request: %v", err)
	}
	req.Host = "app.example.com"
	resp2, err := client.Do(req)
	if err != nil {
		t.Fatalf("request regex-host route: %v", err)
	}
	if got := resp2.Header.Get("X-Got-Path"); got != "/regex/item" {
		_ = resp2.Body.Close()
		t.Fatalf("regex-host route path = %q, want /regex/item", got)
	}
	_ = resp2.Body.Close()
}

func TestReverseProxy_VariableSubstitution(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo-Client-IP", r.Header.Get("X-Client-IP"))
		w.Header().Set("X-Echo-Method", r.Header.Get("X-Method"))
		w.Header().Set("X-Echo-URI", r.Header.Get("X-URI"))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(backend.Close)

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend url: %v", err)
	}

	svc, err := startReverseProxy(context.Background(), config.ReverseProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: map[string][]config.ReverseRouteConfig{
			"*": {
				{
					Path:     "^/echo$",
					Target:   "/echo",
					Backends: []string{backendURL.Host},
					OverHeaders: []string{
						"X-Client-IP=$client_ip",
						"X-Method=$request_method",
						"X-URI=$uri",
					},
				},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("start reverse proxy: %v", err)
	}
	t.Cleanup(svc.close)

	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "http://"+svc.ln.Addr().String()+"/echo", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("X-Forwarded-For", "192.0.2.10, 198.51.100.20")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()

	if got := resp.Header.Get("X-Echo-Client-IP"); got != "192.0.2.10" {
		t.Fatalf("X-Echo-Client-IP = %q, want 192.0.2.10", got)
	}
	if got := resp.Header.Get("X-Echo-Method"); got != http.MethodGet {
		t.Fatalf("X-Echo-Method = %q, want GET", got)
	}
	if got := resp.Header.Get("X-Echo-URI"); got != "/echo" {
		t.Fatalf("X-Echo-URI = %q, want /echo", got)
	}
}

func TestReverseProxy_WebSocket(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.NotFound(w, r)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			mt, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(mt, data); err != nil {
				return
			}
		}
	}))
	t.Cleanup(backend.Close)

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend url: %v", err)
	}

	svc, err := startReverseProxy(context.Background(), config.ReverseProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: map[string][]config.ReverseRouteConfig{
			"*": {
				{Path: "^/ws/(.*)$", Target: "/$1", Backends: []string{backendURL.Host}},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("start reverse proxy: %v", err)
	}
	t.Cleanup(svc.close)

	wsURL := "ws://" + svc.ln.Addr().String() + "/ws/echo"
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws proxy: %v", err)
	}
	defer wsConn.Close()

	const msg = "hello-ws"
	if err := wsConn.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
		t.Fatalf("write ws message: %v", err)
	}
	_, recv, err := wsConn.ReadMessage()
	if err != nil {
		t.Fatalf("read ws message: %v", err)
	}
	if string(recv) != msg {
		t.Fatalf("ws echo = %q, want %q", string(recv), msg)
	}
}

func TestReverseProxy_SupportsH2C(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(backend.Close)

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend url: %v", err)
	}

	svc, err := startReverseProxy(context.Background(), config.ReverseProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: map[string][]config.ReverseRouteConfig{
			"*": {
				{Path: "^/h2c$", Target: "/h2c", Backends: []string{backendURL.Host}},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("start reverse proxy: %v", err)
	}
	t.Cleanup(svc.close)

	client := &http.Client{Transport: &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}}

	resp, err := client.Get("http://" + svc.ln.Addr().String() + "/h2c")
	if err != nil {
		t.Fatalf("h2c request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2 response, got %s", resp.Proto)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("unexpected status=%d body=%s", resp.StatusCode, string(body))
	}
}

func TestReverseProxy_TLSBackend_InsecureSkipVerify_HTTP(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir, "localhost")
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load cert: %v", err)
	}
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "tls-ok")
	}))
	backend.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	backend.StartTLS()
	t.Cleanup(backend.Close)

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend url: %v", err)
	}

	svc, err := startReverseProxy(context.Background(), config.ReverseProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: map[string][]config.ReverseRouteConfig{
			"*": {{
				Path:                  "^/tls$",
				Target:                "/tls",
				TLSBackend:            true,
				TLSInsecureSkipVerify: true,
				Backends:              []string{backendURL.Host},
			}},
		},
	}, nil)
	if err != nil {
		t.Fatalf("start reverse proxy: %v", err)
	}
	t.Cleanup(svc.close)

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + svc.ln.Addr().String() + "/tls")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "tls-ok" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestReverseProxy_TLSBackend_InsecureSkipVerify_WebSocket(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir, "localhost")
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load cert: %v", err)
	}

	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			mt, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(mt, data); err != nil {
				return
			}
		}
	}))
	backend.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	backend.StartTLS()
	t.Cleanup(backend.Close)

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend url: %v", err)
	}

	svc, err := startReverseProxy(context.Background(), config.ReverseProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: map[string][]config.ReverseRouteConfig{
			"*": {{
				Path:                  "^/ws/(.*)$",
				Target:                "/$1",
				TLSBackend:            true,
				TLSInsecureSkipVerify: true,
				Backends:              []string{backendURL.Host},
			}},
		},
	}, nil)
	if err != nil {
		t.Fatalf("start reverse proxy: %v", err)
	}
	t.Cleanup(svc.close)

	wsURL := "ws://" + svc.ln.Addr().String() + "/ws/echo"
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws proxy: %v", err)
	}
	defer wsConn.Close()

	const msg = "hello-tls-ws"
	if err := wsConn.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
		t.Fatalf("write ws: %v", err)
	}
	_, recv, err := wsConn.ReadMessage()
	if err != nil {
		t.Fatalf("read ws: %v", err)
	}
	if string(recv) != msg {
		t.Fatalf("ws echo = %q, want %q", string(recv), msg)
	}
}

func TestReverseProxy_TLSBackend_WithCACert(t *testing.T) {
	dir := t.TempDir()
	caCertFile, _, caCert, caKey := createTestCA(t, dir)
	serverCertFile, serverKeyFile := issueSignedCert(t, dir, "server", "localhost", caCert, caKey, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})

	cert, err := tls.LoadX509KeyPair(serverCertFile, serverKeyFile)
	if err != nil {
		t.Fatalf("load server cert: %v", err)
	}
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ca-ok")
	}))
	backend.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	backend.StartTLS()
	t.Cleanup(backend.Close)

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend url: %v", err)
	}

	svc, err := startReverseProxy(context.Background(), config.ReverseProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: map[string][]config.ReverseRouteConfig{
			"*": {{
				Path:       "^/secure$",
				Target:     "/secure",
				TLSBackend: true,
				TlsCert:    caCertFile,
				Backends:   []string{backendURL.Host},
			}},
		},
	}, nil)
	if err != nil {
		t.Fatalf("start reverse proxy: %v", err)
	}
	t.Cleanup(svc.close)

	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "http://"+svc.ln.Addr().String()+"/secure", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Host = "localhost"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "ca-ok" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestReverseProxy_TLSBackend_VerifyFailsWithoutSkip(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(backend.Close)

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend url: %v", err)
	}

	svc, err := startReverseProxy(context.Background(), config.ReverseProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: map[string][]config.ReverseRouteConfig{
			"*": {{
				Path:       "^/fail$",
				Target:     "/fail",
				TLSBackend: true,
				Backends:   []string{backendURL.Host},
			}},
		},
	}, nil)
	if err != nil {
		t.Fatalf("start reverse proxy: %v", err)
	}
	t.Cleanup(svc.close)

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + svc.ln.Addr().String() + "/fail")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status=%d, want 502", resp.StatusCode)
	}
}

func TestReverseProxy_TLSBackend_MutualExclusive(t *testing.T) {
	_, err := startReverseProxy(context.Background(), config.ReverseProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: map[string][]config.ReverseRouteConfig{
			"*": {{
				Path:                  "^/x$",
				TLSBackend:            true,
				TLSInsecureSkipVerify: true,
				TlsCert:               "/etc/certs/ca.pem",
				Backends:              []string{"127.0.0.1:8443"},
			}},
		},
	}, nil)
	if err == nil {
		t.Fatal("expected error for mutually exclusive tls options")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReverseProxyRouteLogRedactsSensitiveMetadataAndUsesPrivatePermissions(t *testing.T) {
	logFile := t.TempDir() + "/route.log"
	if err := os.WriteFile(logFile, []byte("existing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(logFile, 0o644); err != nil {
		t.Fatal(err)
	}
	route := &compiledReverseRoute{cfg: config.ReverseRouteConfig{LogFile: logFile}}
	if err := setupReverseRouteLogger(route); err != nil {
		t.Fatalf("setup route logger: %v", err)
	}
	t.Cleanup(func() {
		if route.logFile != nil {
			_ = route.logFile.Close()
		}
	})

	req := httptest.NewRequest(http.MethodGet, "https://api.example.com/private?token=query-secret", nil)
	req.Header.Set("Authorization", "Bearer request-secret")
	req.Header.Set("Cookie", "session=cookie-secret")
	req.Header.Set("X-Api-Key", "api-key-secret")
	req.Header.Set("Content-Type", "application/json")
	resp := &http.Response{
		StatusCode: http.StatusOK,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header: http.Header{
			"Content-Type": []string{"application/json"},
			"Set-Cookie":   []string{"session=response-secret"},
		},
	}

	svc := &reverseProxyService{}
	svc.logRequest(route, req, "in")
	svc.logResponse(route, resp, "out")
	if err := route.logFile.Close(); err != nil {
		t.Fatal(err)
	}
	route.logFile = nil

	info, err := os.Stat(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("route log mode = %o, want 600", got)
	}
	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	logged := string(data)
	for _, secret := range []string{"query-secret", "request-secret", "cookie-secret", "api-key-secret", "response-secret"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("route log leaked %q: %s", secret, logged)
		}
	}
	if !strings.Contains(logged, "GET /private HTTP/1.1") || !strings.Contains(logged, "Content-Type: application/json") {
		t.Fatalf("route log omitted safe request metadata: %s", logged)
	}
}
