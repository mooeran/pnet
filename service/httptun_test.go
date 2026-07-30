package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pnet/config"

	"github.com/gorilla/websocket"
	"golang.org/x/net/http2"
)

func TestStartHttpTunServerSupportsH2C(t *testing.T) {
	targetAddr := startEchoTarget(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tmp addr: %v", err)
	}
	serverListen := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	svc, err := startHttpTun(ctx, config.HttpTunConfig{
		Enabled: true,
		Server: config.HttpTunServerConfig{
			Enabled:      true,
			Listen:       serverListen,
			TunnelPath:   "/_tunnel/test",
			AuthToken:    "token",
			AllowTargets: []string{targetAddr},
		},
	})
	if err != nil {
		t.Fatalf("start httptun server: %v", err)
	}
	defer svc.close()

	client := &http.Client{Transport: &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}}

	reqBody := []byte(`{"version":1,"target":"` + targetAddr + `","mode":"stream"}`)
	req, err := http.NewRequest(http.MethodPost, "http://"+serverListen+"/_tunnel/test/v1/open", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer token")

	resp, err := client.Do(req)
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

func TestStartHttpTunServerSupportsHTTP11(t *testing.T) {
	targetAddr := startEchoTarget(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tmp addr: %v", err)
	}
	serverListen := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	svc, err := startHttpTun(ctx, config.HttpTunConfig{
		Enabled: true,
		Server: config.HttpTunServerConfig{
			Enabled:      true,
			Listen:       serverListen,
			TunnelPath:   "/_tunnel/test",
			AuthToken:    "token",
			AllowTargets: []string{targetAddr},
		},
	})
	if err != nil {
		t.Fatalf("start httptun server: %v", err)
	}
	defer svc.close()

	reqBody := []byte(`{"version":1,"target":"` + targetAddr + `","mode":"stream"}`)
	req, err := http.NewRequest(http.MethodPost, "http://"+serverListen+"/_tunnel/test/v1/open", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer token")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http/1.1 request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 1 {
		t.Fatalf("expected HTTP/1.x response, got %s", resp.Proto)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("unexpected status=%d body=%s", resp.StatusCode, string(body))
	}
}

func TestStartHttpTunServerSupportsVirtualTarget(t *testing.T) {
	oldVSMgr := VSMgr
	VSMgr = NewVirtSrvMgr(context.Background())
	t.Cleanup(func() {
		VSMgr.Close()
		VSMgr = oldVSMgr
	})

	virtualTarget := "@httptun-echo"
	targetListener, err := VSMgr.Listen(virtualTarget)
	if err != nil {
		t.Fatalf("listen virtual target: %v", err)
	}
	t.Cleanup(func() { _ = targetListener.Close() })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tmp addr: %v", err)
	}
	serverListen := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc, err := startHttpTun(ctx, config.HttpTunConfig{
		Enabled: true,
		Server: config.HttpTunServerConfig{
			Enabled:      true,
			Listen:       serverListen,
			TunnelPath:   "/_tunnel/test",
			AllowTargets: []string{virtualTarget},
		},
	})
	if err != nil {
		t.Fatalf("start httptun server: %v", err)
	}
	defer svc.close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := targetListener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()

	resp, err := http.Post("http://"+serverListen+"/_tunnel/test/v1/open", "application/json",
		strings.NewReader(`{"version":1,"target":"@httptun-echo","mode":"stream"}`))
	if err != nil {
		t.Fatalf("open virtual target: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("unexpected status=%d body=%s", resp.StatusCode, body)
	}

	select {
	case conn := <-accepted:
		_ = conn.Close()
	case <-time.After(time.Second):
		t.Fatal("virtual target did not accept httptun connection")
	}
}

func startEchoTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo target: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestStartHttpTunServerProxyPassHTTP(t *testing.T) {
	proxyBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proxy-Pass", "ok")
		_, _ = io.WriteString(w, "proxied "+r.URL.Path+"?"+r.URL.RawQuery)
	}))
	defer proxyBackend.Close()

	targetAddr := startEchoTarget(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tmp addr: %v", err)
	}
	serverListen := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	svc, err := startHttpTun(ctx, config.HttpTunConfig{
		Enabled: true,
		Server: config.HttpTunServerConfig{
			Enabled:      true,
			Listen:       serverListen,
			TunnelPath:   "/_tunnel/test",
			ProxyPass:    proxyBackend.URL,
			AuthToken:    "token",
			AllowTargets: []string{targetAddr},
		},
	})
	if err != nil {
		t.Fatalf("start httptun server: %v", err)
	}
	defer svc.close()

	resp, err := http.Get("http://" + serverListen + "/hello/world?x=1")
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("unexpected status=%d body=%s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Proxy-Pass") != "ok" {
		t.Fatalf("expected proxypass header, got %q", resp.Header.Get("X-Proxy-Pass"))
	}
	body, _ := io.ReadAll(resp.Body)
	if strings.TrimSpace(string(body)) != "proxied /hello/world?x=1" {
		t.Fatalf("unexpected proxied body: %q", string(body))
	}
}

func TestStartHttpTunServerProxyPassWebSocket(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	proxyBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		msgType, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.WriteMessage(msgType, append([]byte("echo:"), msg...))
	}))
	defer proxyBackend.Close()

	targetAddr := startEchoTarget(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tmp addr: %v", err)
	}
	serverListen := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	svc, err := startHttpTun(ctx, config.HttpTunConfig{
		Enabled: true,
		Server: config.HttpTunServerConfig{
			Enabled:      true,
			Listen:       serverListen,
			TunnelPath:   "/_tunnel/test",
			ProxyPass:    proxyBackend.URL,
			AuthToken:    "token",
			AllowTargets: []string{targetAddr},
		},
	})
	if err != nil {
		t.Fatalf("start httptun server: %v", err)
	}
	defer svc.close()

	wsURL := "ws://" + serverListen + "/ws"
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("websocket dial failed: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatalf("websocket write failed: %v", err)
	}
	_, msg, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("websocket read failed: %v", err)
	}
	if string(msg) != "echo:hello" {
		t.Fatalf("unexpected websocket response: %q", string(msg))
	}
}
