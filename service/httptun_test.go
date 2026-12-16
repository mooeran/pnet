package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pnet/config"
	"pnet/httptun"

	"github.com/gorilla/websocket"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"golang.org/x/net/http2"
)

func TestHTTPTunServiceStatsAndRedactedRouterLogs(t *testing.T) {
	logger := log.StandardLogger()
	hooks, level := logger.ReplaceHooks(make(log.LevelHooks)), logger.GetLevel()
	hook := logtest.NewGlobal()
	logger.SetLevel(log.DebugLevel)
	defer func() {
		logger.SetLevel(level)
		logger.ReplaceHooks(hooks)
	}()

	svc, err := startHttpTun(t.Context(), config.HttpTunConfig{
		Enabled: true,
		Server: config.HttpTunServerConfig{
			Enabled: true, Listen: "127.0.0.1:0", TunnelPath: "/tun", AllowTargets: []string{"target"},
			SessionStats: config.HttpTunSessionStats{Enabled: true, Interval: "15ms"},
		},
		Clients: []config.HttpTunClientEntry{{
			Listen: "127.0.0.1:0", ServerURL: "http://127.0.0.1:1", TunnelPath: "/tun", Target: "target",
			EdgeFeedback: "observe", SessionStats: config.HttpTunSessionStats{Enabled: true, Interval: "15ms"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.close()
	router, err := newHTTPTunServerRouter("/tun", "http://private-origin.test", svc.serverHandler)
	if err != nil {
		t.Fatal(err)
	}
	router.proxyHandler.Transport = noHTTPTransport{err: errors.New("private-go-error")}
	request := httptest.NewRequest(http.MethodGet, "/private-sid/private-token?secret=secret", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadGateway {
		t.Fatalf("proxy status = %d", response.Code)
	}

	serverID, clientID := svc.serverHandler.LogInstance(), svc.clients[0].LogInstance()
	formatter := &log.JSONFormatter{}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		var server, client, proxyError bool
		for _, e := range hook.AllEntries() {
			p, err := formatter.Format(e)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(p, []byte("private-")) || bytes.Contains(p, []byte("secret=secret")) {
				t.Fatalf("private request data appeared in log %q", e.Message)
			}
			if e.Message == "httptun session stats" {
				server = server || e.Data["instance"] == serverID && e.Data["side"] == "server"
				client = client || e.Data["instance"] == clientID && e.Data["side"] == "client"
			}
			proxyError = proxyError || e.Message == "httptun HTTP library reported an error"
		}
		if server && client && proxyError {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("did not observe both periodic summaries and the proxy error category")
}

type noHTTPTransport struct{ err error }

func (rt noHTTPTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, rt.err }

func startHTTPTunTestServer(t *testing.T, target string) config.HttpTunClientEntry {
	t.Helper()
	const tunnelPath = "/tun"
	svc, err := startHttpTun(t.Context(), config.HttpTunConfig{
		Enabled: true,
		Server: config.HttpTunServerConfig{
			Enabled: true, Listen: "127.0.0.1:0", TunnelPath: tunnelPath, AllowTargets: []string{target},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.close)
	return config.HttpTunClientEntry{
		ServerURL: "http://" + svc.serverListener.Addr().String(), TunnelPath: tunnelPath, Target: target,
	}
}

func TestHTTPTunClientServiceListeners(t *testing.T) {
	useSOCKS5VirtualManager(t)
	for _, addr := range []string{"unix://" + filepath.Join(t.TempDir(), "tun.sock"), "@httptun:123"} {
		t.Run(addr, func(t *testing.T) {
			entry := startHTTPTunTestServer(t, listenTCPEcho(t, "ping", "pong"))
			entry.Listen = addr
			pm := newProxyManager(t.Context(), nil, "")
			t.Cleanup(pm.Close)
			if err := pm.Update(&config.Config{HttpTun: config.HttpTunConfig{
				Enabled: true, Clients: []config.HttpTunClientEntry{entry},
			}}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := netVirtDial(ctx, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(conn, "ping"); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 4)
			if _, err := io.ReadFull(conn, got); err != nil || string(got) != "pong" {
				t.Fatalf("tunneled reply = %q, %v", got, err)
			}
		})
	}
}

func TestHTTPTunVirtualSOCKS5TCPAndUDP(t *testing.T) {
	mgr := useSOCKS5VirtualManager(t)
	const exitAddr, tunnelAddr = "@socks-exit", "@socks-tunnel"
	exit, err := startSocksProxy(t.Context(), config.SocksProxyConfig{
		Enabled: true, Listen: exitAddr,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(exit.close)
	clientEntry := startHTTPTunTestServer(t, exitAddr)
	clientEntry.Listen = tunnelAddr
	pm := newProxyManager(t.Context(), nil, "")
	t.Cleanup(pm.Close)
	if err := pm.Update(&config.Config{
		Socks5: config.SocksProxyConfig{Enabled: true, Listeners: []config.SocksListenerConfig{
			{Listen: "@other-ingress", Upstream: "@other-tunnel"}, {Listen: "127.0.0.1:0", Upstream: tunnelAddr},
		}},
		HttpTun: config.HttpTunConfig{
			Enabled: true, Clients: []config.HttpTunClientEntry{clientEntry},
		},
	}); err != nil {
		t.Fatal(err)
	}
	localAddr := pm.socks[1].ln.Addr().String()

	t.Run("CONNECT half-close", func(t *testing.T) {
		response := bytes.Repeat([]byte("after half-close\n"), mgr.bufferSize/17+1)
		target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer target.Close()
		targetDone := make(chan error, 1)
		go func() {
			conn, err := target.AcceptTCP()
			if err != nil {
				targetDone <- err
				return
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				targetDone <- err
				return
			}
			req, err := io.ReadAll(conn)
			if err != nil || string(req) != "request" {
				targetDone <- fmt.Errorf("target read %q, %v", req, err)
				return
			}
			_, err = conn.Write(response)
			targetDone <- err
		}()
		conn := dialSOCKS5NoAuth(t, localAddr).(*net.TCPConn)
		if err := writeSOCKS5Connect(conn, target.Addr().String()); err != nil {
			t.Fatal(err)
		}
		if _, rep, err := readSOCKS5Reply(conn); err != nil || rep != socks5ReplyOK {
			t.Fatalf("CONNECT reply=%d err=%v", rep, err)
		}
		if _, err := io.WriteString(conn, "request"); err != nil {
			t.Fatal(err)
		}
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(conn)
		if err != nil || !bytes.Equal(got, response) {
			t.Fatalf("response after half-close got %d bytes, want %d: %v", len(got), len(response), err)
		}
		if err := <-targetDone; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("UDP ASSOCIATE", func(t *testing.T) {
		control := dialSOCKS5NoAuth(t, localAddr)
		if _, err := control.Write([]byte{socks5Version, socks5CmdUDP, 0, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		var reply [10]byte
		if _, err := io.ReadFull(control, reply[:]); err != nil || reply[1] != socks5ReplyOK || reply[3] != socks5AtypIPv4 {
			t.Fatalf("UDP ASSOCIATE reply=%v err=%v", reply, err)
		}
		relay := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:]))}
		conn, err := net.DialUDP("udp4", nil, relay)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		target := listenUDPEcho(t, "udp4", net.IPv4(127, 0, 0, 1))
		packet, err := encodeSOCKS5UDPResponse(target, []byte("udp-over-httptun"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(packet); err != nil {
			t.Fatal(err)
		}
		var got [128]byte
		n, err := conn.Read(got[:])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got[:n], packet) {
			t.Fatalf("UDP reply=%x, want %x", got[:n], packet)
		}
	})
}

func TestHTTPTunVirtualProxyReloadAndRollback(t *testing.T) {
	mgr := useSOCKS5VirtualManager(t)
	const stable, partial, occupied = "@stable", "@partial", "@occupied"
	blocker, err := mgr.Listen(occupied)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blocker.Close() })
	cfg := func(addrs ...string) *config.Config {
		tun := config.HttpTunConfig{Enabled: true}
		for _, addr := range addrs {
			tun.Clients = append(tun.Clients, config.HttpTunClientEntry{
				Listen: addr, ServerURL: "http://localhost", TunnelPath: "/tun", Target: "@target",
			})
		}
		return &config.Config{HttpTun: tun}
	}
	pm := newProxyManager(t.Context(), nil, "")
	t.Cleanup(pm.Close)

	if err := pm.Update(cfg(partial, occupied)); err == nil || !strings.Contains(err.Error(), "client[1]") {
		t.Fatalf("partial startup error = %v", err)
	}
	if mgr.serverByName(partial) != nil {
		t.Fatal("partial startup left a virtual listener registered")
	}
	if err := pm.Update(cfg(stable)); err != nil {
		t.Fatal(err)
	}
	before := mgr.serverByName(stable)
	if err := pm.Update(cfg(stable)); err != nil {
		t.Fatalf("same-name reload: %v", err)
	}
	reloaded := mgr.serverByName(stable)
	if reloaded == nil || reloaded == before {
		t.Fatal("same-name reload did not install a fresh listener")
	}
	if err := pm.Update(cfg(stable, partial, occupied)); err == nil ||
		!strings.Contains(err.Error(), "client[2]") || strings.Contains(err.Error(), "rollback failed") {
		t.Fatalf("failed reload error = %v, want bind error and successful rollback", err)
	}
	if restored := mgr.serverByName(stable); restored == nil || restored == reloaded {
		t.Fatal("rollback did not restore a fresh listener")
	}
	if mgr.serverByName(partial) != nil || mgr.serverByName(occupied) != blocker {
		t.Fatal("rollback left a partial listener or removed the occupied listener")
	}
}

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

	if srv := svc.serverHTTP; srv.ReadHeaderTimeout != 10*time.Second || srv.IdleTimeout != 120*time.Second ||
		srv.ReadTimeout != 0 || srv.WriteTimeout != 0 {
		t.Fatalf("unexpected HTTP timeouts: header=%v idle=%v read=%v write=%v",
			srv.ReadHeaderTimeout, srv.IdleTimeout, srv.ReadTimeout, srv.WriteTimeout)
	}

	client := &http.Client{Transport: &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}}

	reqBody := []byte(`{"auth_token":"token","target":"` + targetAddr + `"}`)
	req, err := http.NewRequest(http.MethodPost, "http://"+serverListen+"/_tunnel/test/open", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}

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

	reqBody := []byte(`{"auth_token":"token","target":"` + targetAddr + `"}`)
	req, err := http.NewRequest(http.MethodPost, "http://"+serverListen+"/_tunnel/test/open", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}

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
			Enabled:        true,
			Listen:         serverListen,
			TunnelPath:     "/_tunnel/test",
			AllowTargets:   []string{virtualTarget},
			RotateInterval: "30ms",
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

	client, err := httptun.NewClient(httptun.ClientConfig{
		Listen: "127.0.0.1:0", ServerURL: "http://" + serverListen,
		TunnelPath: "/_tunnel/test", Target: virtualTarget,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := net.DialTimeout("tcp", client.ListenAddr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	local := conn.(*net.TCPConn)
	_ = local.SetDeadline(time.Now().Add(2 * time.Second))

	var target net.Conn
	select {
	case target = <-accepted:
		defer target.Close()
	case <-time.After(time.Second):
		t.Fatal("virtual target did not accept httptun connection")
	}
	_ = target.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(local, "request"); err != nil {
		t.Fatal(err)
	}
	if err := local.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(target); err != nil || string(got) != "request" {
		t.Fatalf("virtual target upload: %q, %v", got, err)
	}

	// Keep the virtual target idle through several read deadlines and rotations.
	time.Sleep(100 * time.Millisecond)
	if _, err := io.WriteString(target, "response after upload FIN"); err != nil {
		t.Fatal(err)
	}
	if err := target.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(local); err != nil || string(got) != "response after upload FIN" {
		t.Fatalf("virtual target download: %q, %v", got, err)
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
