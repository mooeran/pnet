package httptun

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pnet/config"

	"github.com/quic-go/quic-go/http3"
)

const edgeTestHost = "edge.example.com"

func edgeTestServer(t *testing.T, ip, port string, tlsConfig *tls.Config, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(handler)
	_ = s.Listener.Close()
	listener, err := net.Listen("tcp4", net.JoinHostPort(ip, port))
	if err != nil {
		t.Fatal(err)
	}
	s.Listener, s.TLS = listener, tlsConfig
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func edgeTestClient(t *testing.T, serverURL string, roots *x509.CertPool, h3 bool, sharing string, ips ...string) (*Client, *adaptiveHTTPTransport) {
	t.Helper()
	c, err := NewClient(ClientConfig{
		Listen: "127.0.0.1:0", Target: "127.0.0.1:1", TunnelPath: "/tun", ServerURL: serverURL,
		EdgePrefer: true, EdgeIPs: ips, EnableHTTP3: &h3, ConnectionSharing: sharing,
		DialTimeout: time.Second, RequestTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	a := c.httpClient.Transport.(*adaptiveHTTPTransport)
	a.base.TLSClientConfig.RootCAs = roots
	a.down.TLSClientConfig.RootCAs = roots
	if h, ok := a.h3.(*http3.Transport); ok {
		h.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	return c, a
}

func edgeTestURL(s *httptest.Server) (string, string) {
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	return "https://" + net.JoinHostPort(edgeTestHost, port), port
}

func edgeCertificate(t *testing.T, host string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, root
}

func TestEdgeProbesRequireValidTLSAndHead405(t *testing.T) {
	server, err := NewServer(ServerConfig{TunnelPath: "/tun", AllowTargets: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	var heads atomic.Int32
	checkHead := func(r *http.Request) {
		heads.Add(1)
		host, _, _ := net.SplitHostPort(r.Host)
		if r.Method != http.MethodHead || r.URL.Path != "/tun/open" || r.TLS.ServerName != edgeTestHost || host != edgeTestHost {
			t.Errorf("probe method=%s path=%s SNI=%s Host=%s", r.Method, r.URL.Path, r.TLS.ServerName, r.Host)
		}
	}
	good := edgeTestServer(t, "127.0.0.1", "0", nil, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if r.TLS.ServerName != edgeTestHost || !strings.HasPrefix(r.Host, edgeTestHost+":") {
				t.Errorf("business SNI=%s Host=%s", r.TLS.ServerName, r.Host)
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		checkHead(r)
		server.ServeHTTP(w, r)
	})
	serverURL, port := edgeTestURL(good)
	for i, code := range []int{http.StatusForbidden, 530} {
		edgeTestServer(t, fmt.Sprintf("127.0.0.%d", i+2), port, nil, func(w http.ResponseWriter, r *http.Request) {
			checkHead(r)
			w.WriteHeader(code)
		})
	}
	wrong, wrongRoot := edgeCertificate(t, "other.example.net")
	edgeTestServer(t, "127.0.0.4", port, &tls.Config{Certificates: []tls.Certificate{wrong}}, func(w http.ResponseWriter, r *http.Request) {
		t.Error("request reached a server with a mismatched certificate")
	})
	roots := x509.NewCertPool()
	roots.AddCert(good.Certificate())
	roots.AddCert(wrongRoot)
	c, a := edgeTestClient(t, serverURL, roots, false, "shared")
	okIP := netip.MustParseAddr("127.0.0.1")
	badIP := netip.MustParseAddr("127.0.0.4")
	candidates := []netip.Addr{okIP, netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3"), badIP}
	seedEdge(a.edge, edgeResult{badIP, time.Nanosecond})
	selection := a.edge.selection()
	results := a.edge.probe(t.Context(), a.base.TLSClientConfig, candidates)
	accepted := slices.DeleteFunc(slices.Clone(results), func(r edgeProbeResult) bool { return !r.admitted() })
	if len(accepted) != 1 || accepted[0].ip != okIP || heads.Load() != 3 {
		t.Fatalf("HEAD count %d, probe results %+v", heads.Load(), results)
	}
	server.mu.Lock()
	sessions := len(server.sessions)
	server.mu.Unlock()
	if sessions != 0 {
		t.Fatalf("HEAD created %d sessions", sessions)
	}
	a.edge.update(selection, testEdgeBatch(a.edge, results), results, time.Now(), edgeRecheck{})
	if a.edge.selection() != selection {
		t.Fatal("probe changed the current edge without a verified control and recheck")
	}
	_, err = c.open(t.Context())
	var hostnameError x509.HostnameError
	if !errors.As(err, &hostnameError) {
		t.Fatalf("wanted TLS hostname error, got %v", err)
	}
	if a.edge.selection().ip != okIP || time.Until(a.edge.cooldown[badIP]) < 2*time.Minute {
		t.Fatal("TLS failure did not cool the edge and promote the next one")
	}
	_, err = c.open(t.Context())
	if err == nil || err.Error() != "open status 401" || a.edge.selection().ip != okIP {
		t.Fatalf("business 401 changed the edge or did not reach it: %v", err)
	}
}

func TestEdgeSessionHTTP1KeepsDialAddressOnNextDownload(t *testing.T) {
	gets := make(chan string, 3)
	handler := func(ip string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			gets <- ip + " " + r.Method + " " + r.URL.Path
			if r.TLS.ServerName != edgeTestHost {
				t.Errorf("SNI = %s", r.TLS.ServerName)
			}
			w.WriteHeader(http.StatusOK)
		}
	}
	first := edgeTestServer(t, "127.0.0.1", "0", nil, handler("first"))
	serverURL, port := edgeTestURL(first)
	edgeTestServer(t, "127.0.0.2", port, nil, handler("second"))
	roots := x509.NewCertPool()
	roots.AddCert(first.Certificate())
	c, a := edgeTestClient(t, serverURL, roots, false, "session")
	old := netip.MustParseAddr("127.0.0.1")
	next := netip.MustParseAddr("127.0.0.2")
	seedEdge(a.edge, edgeResult{old, 100 * time.Millisecond})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client, closeConn, err := a.newSessionClient(ctx, cancel, c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeConn()
	get := func(client *http.Client, suffix, want string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint("/down/id/"+suffix), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		select {
		case got := <-gets:
			if got != want+" GET /tun/down/id/"+suffix {
				t.Fatal(got)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	get(client, "token-1", "first")
	seedEdge(a.edge, edgeResult{next, 50 * time.Millisecond}, edgeResult{old, 100 * time.Millisecond})
	get(client, "token-2", "first")
	client, closeNext, err := a.newSessionClient(ctx, cancel, c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeNext()
	get(client, "token-3", "second")
}

func TestEdgeGainCooldownAndIdle(t *testing.T) {
	ip1, ip2 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	control := netip.MustParseAddr("198.51.100.1")
	var changes int
	e := &edgePreference{cooldown: make(map[netip.Addr]time.Time), wake: make(chan uint64, 1), onChange: func() { changes++ }}
	now := time.Now()
	seedEdge(e, edgeResult{ip1, 50 * time.Millisecond}, edgeResult{control, 70 * time.Millisecond})
	if intent := testEdgeUpdate(e, now, edgeOK(ip2, 31), edgeOK(ip1, 50), edgeOK(control, 70)); intent.best.IsValid() {
		t.Fatal("planned a switch with a gain under 20 ms")
	}
	if e.selection().ip != ip1 || changes != 1 {
		t.Fatal("switched with a gain under 20 ms")
	}
	confirmEdge(t, e, now, edgeOK(ip2, 29), edgeOK(ip1, 50), edgeOK(control, 70))
	second := e.selection()
	if second.ip != ip2 || changes != 2 {
		t.Fatal("did not switch with a gain over 20 ms")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	e.failed(second, errors.New("dial interrupted"), ctx)
	if e.selection() != second {
		t.Fatal("cancellation evicted the edge")
	}
	var failures sync.WaitGroup
	for range 10 {
		failures.Go(func() { e.failed(second, errors.New("dial failed"), t.Context()) })
	}
	failures.Wait()
	if e.selection().ip != ip1 || changes != 3 || len(e.cooldown) != 1 {
		t.Fatal("concurrent reports removed more than the failed edge")
	}
	ranked := []edgeProbeResult{edgeOK(ip2, 1), edgeOK(ip1, 50), edgeOK(control, 70)}
	if intent := testEdgeUpdate(e, now.Add(2*time.Minute), ranked...); intent.best.IsValid() {
		t.Fatal("planned a switch during cooldown")
	}
	if e.selection().ip != ip1 {
		t.Fatal("selected edge during cooldown")
	}
	confirmEdge(t, e, now.Add(4*time.Minute), ranked...)
	if e.selection().ip != ip2 {
		t.Fatal("edge still excluded after cooldown")
	}
	var previous uint64
	if e.pause(&previous) || !e.pause(&previous) || e.selection().ip.IsValid() || e.newSession().ip.IsValid() {
		t.Fatal("idle stop did not clear the selection for the next session")
	}
	select {
	case <-e.wake:
	default:
		t.Fatal("new session did not wake the scan")
	}
}

func TestEdgeQUICFailureFallsBackToSameTCPAddress(t *testing.T) {
	server := edgeTestServer(t, "127.0.0.1", "0", nil, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	serverURL, _ := edgeTestURL(server)
	packet, err := net.ListenPacket("udp4", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	c, a := edgeTestClient(t, serverURL, roots, true, "session")
	a.probeTimeout = 150 * time.Millisecond
	a.useH3 = true
	ip := netip.MustParseAddr("127.0.0.1")
	seedEdge(a.edge, edgeResult{ip, time.Millisecond})
	selection := a.edge.selection()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client, closeConn, err := a.newSessionClient(ctx, cancel, c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeConn()
	_ = packet.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := packet.ReadFrom(make([]byte, 1500)); err != nil {
		t.Fatalf("QUIC did not dial the edge: %v", err)
	}
	if a.edge.selection() != selection || len(a.edge.cooldown) != 0 {
		t.Fatal("QUIC failure evicted the edge")
	}
	resp, err := client.Get(c.endpoint("/open"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.ProtoMajor != 1 || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("TCP fallback returned HTTP/%d %d", resp.ProtoMajor, resp.StatusCode)
	}
}

func TestEdgeRangeSource(t *testing.T) {
	tests := []struct {
		name, body string
		status     int
		want       []netip.Prefix
	}{
		{"remote", `{"success":true,"result":{"ipv4_cidrs":["192.0.2.0/24","198.51.100.0/24"],"ipv6_cidrs":["::/0"]}}`, 200,
			[]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24")}},
		{"failed", `{"success":false,"result":{"ipv4_cidrs":["192.0.2.0/24"]}}`, 200, nil},
		{"missing-success", `{"result":{"ipv4_cidrs":["192.0.2.0/24"]}}`, 200, nil},
		{"empty", `{"success":true,"result":{"ipv4_cidrs":[]}}`, 200, nil},
		{"malformed", `{"success":true,"result":{"ipv4_cidrs":["192.0.2.1"]}}`, 200, nil},
		{"ipv6", `{"success":true,"result":{"ipv4_cidrs":["192.0.2.0/24","::/0"]}}`, 200, nil},
		{"http-error", "", 503, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
					t.Errorf("unexpected list request: %s %v", r.Method, r.Header)
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer server.Close()
			src := edgeRangeSource{fetch: func(ctx context.Context) ([]netip.Prefix, error) {
				return fetchEdgeRanges(ctx, server.URL)
			}}
			want := tt.want
			if want == nil {
				want = fallbackEdgeRanges
				if len(want) != 15 {
					t.Fatal("incorrect fallback list size")
				}
			}
			var wait sync.WaitGroup
			for range 3 {
				wait.Go(func() {
					if got := src.get(t.Context()); !slices.Equal(got, want) {
						t.Errorf("ranges = %v, want %v", got, want)
					}
				})
			}
			wait.Wait()
			if requests.Load() != 1 {
				t.Fatalf("list requests = %d", requests.Load())
			}
			for _, prefix := range want {
				seen := make(map[netip.Addr]bool)
				for range 64 {
					ip := sampleEdgeIP(prefix, false)
					if !prefix.Contains(ip) {
						t.Fatalf("sample %v outside %v", ip, prefix)
					}
					seen[ip] = true
				}
				if len(seen) <= 8 {
					t.Fatalf("full-range sampler produced only %d addresses from %v", len(seen), prefix)
				}
			}
		})
	}
}

func TestEdgeStartWhileFetchingUsesDNSAndCloseCancelsFetch(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	c, a := edgeTestClient(t, "https://"+edgeTestHost, nil, false, "session")
	a.edge.ranges = &edgeRangeSource{fetch: func(ctx context.Context) ([]netip.Prefix, error) {
		defer close(stopped)
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	dial := make(chan string, 1)
	a.base.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		dial <- address
		return nil, errors.New("test DNS dial")
	}
	if err := c.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("asynchronous fetch did not start")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, _, err := a.newSessionClient(ctx, cancel, c.cfg); err == nil {
		t.Fatal("expected stub dial failure")
	}
	if got := <-dial; got != edgeTestHost+":443" {
		t.Fatalf("dial during fetch = %s", got)
	}
	c.Close()
	select {
	case <-stopped:
	default:
		t.Fatal("fetch still running after Close")
	}
}

func TestFixedEdgeIPsSkipFetchAndCloseStopsHeadProbe(t *testing.T) {
	cert, root := edgeCertificate(t, "localhost")
	head := make(chan struct{}, 1)
	stopped := make(chan struct{}, 1)
	server := edgeTestServer(t, "127.0.0.1", "0", &tls.Config{Certificates: []tls.Certificate{cert}}, func(w http.ResponseWriter, r *http.Request) {
		head <- struct{}{}
		<-r.Context().Done()
		stopped <- struct{}{}
	})
	_, port := edgeTestURL(server)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	c, a := edgeTestClient(t, "https://localhost:"+port, roots, false, "session", "127.0.0.1")
	var requests atomic.Int32
	a.edge.ranges = &edgeRangeSource{fetch: func(context.Context) ([]netip.Prefix, error) {
		requests.Add(1)
		return nil, errors.New("unexpected fetch")
	}}
	if err := c.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-head:
	case <-time.After(2 * time.Second):
		t.Fatal("HEAD did not start")
	}
	closed := make(chan struct{})
	go func() { c.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel the running HEAD probe")
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("HEAD socket still open after Close")
	}
	if requests.Load() != 0 {
		t.Fatal("fetched ranges despite fixed IPs")
	}
}

func TestEdgeTCPFailureDoesNotRetryWithinSession(t *testing.T) {
	c, a := edgeTestClient(t, "https://"+edgeTestHost, nil, false, "session")
	first, next := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	seedEdge(a.edge, edgeResult{first, time.Millisecond}, edgeResult{next, 2 * time.Millisecond})
	var addresses []string
	a.base.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
		addresses = append(addresses, addr)
		return nil, errors.New("test TCP failure")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, _, err := a.newSessionClient(ctx, cancel, c.cfg); err == nil {
		t.Fatal("expected failed session")
	}
	if !slices.Equal(addresses, []string{"192.0.2.1:443"}) || a.edge.selection().ip != next {
		t.Fatalf("first session attempts = %v, next = %v", addresses, a.edge.selection())
	}
	if _, _, err := a.newSessionClient(ctx, cancel, c.cfg); err == nil {
		t.Fatal("expected second failed session")
	}
	if !slices.Equal(addresses, []string{"192.0.2.1:443", "192.0.2.2:443"}) || a.edge.selection().ip.IsValid() {
		t.Fatalf("second session attempts = %v, next = %v", addresses, a.edge.selection())
	}
}

func TestEdgeConfigValidation(t *testing.T) {
	tests := []struct {
		name, url, socks string
		enabled          bool
		ips              []string
		ok               bool
	}{
		{name: "default", url: "http://127.0.0.1", ok: true},
		{name: "with-ip", url: "https://edge.example.com:8443", enabled: true, ips: []string{"192.0.2.1"}, ok: true},
		{name: "without-ips", url: "https://edge.example.com", enabled: true, ok: true},
		{name: "disabled-with-ip", url: "https://edge.example.com", ips: []string{"192.0.2.1"}},
		{name: "socks", url: "https://edge.example.com", enabled: true, socks: "127.0.0.1:1080"},
		{name: "http", url: "http://edge.example.com", enabled: true},
		{name: "ipv4-host", url: "https://192.0.2.1", enabled: true},
		{name: "ipv6-host", url: "https://[2001:db8::1]", enabled: true},
		{name: "ipv6-with-zone", url: "https://[fe80::1%25eth0]", enabled: true},
		{name: "ipv6-edge", url: "https://edge.example.com", enabled: true, ips: []string{"2001:db8::1"}},
		{name: "cidr", url: "https://edge.example.com", enabled: true, ips: []string{"192.0.2.0/24"}},
		{name: "too-many", url: "https://edge.example.com", enabled: true, ips: slices.Repeat([]string{"192.0.2.1"}, 9)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry := config.HttpTunClientEntry{
				Listen: "127.0.0.1:0", TunnelPath: "/tun", Target: "localhost:80",
				ServerURL: tt.url, Socks5Proxy: tt.socks, EdgePrefer: tt.enabled, EdgeIPs: tt.ips,
			}
			if err := entry.Validate(); (err == nil) != tt.ok {
				t.Fatalf("validation error = %v, want valid = %v", err, tt.ok)
			}
		})
	}
}

func TestSharedHTTP3EdgeChangePreservesActiveDownload(t *testing.T) {
	tcp := httptest.NewTLSServer(http.NotFoundHandler())
	defer tcp.Close()
	serverURL, port := edgeTestURL(tcp)
	finish := make(chan struct{})
	var finishOnce sync.Once
	defer finishOnce.Do(func() { close(finish) })
	startQUIC := func(ip string, handler http.HandlerFunc) {
		t.Helper()
		pc, err := net.ListenPacket("udp4", net.JoinHostPort(ip, port))
		if err != nil {
			t.Fatal(err)
		}
		h := &http3.Server{TLSConfig: tcp.TLS, Handler: handler}
		t.Cleanup(func() { _ = h.Close(); _ = pc.Close() })
		go func() { _ = h.Serve(pc) }()
	}
	startQUIC("127.0.0.1", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != edgeTestHost || r.Host != net.JoinHostPort(edgeTestHost, port) {
			t.Errorf("shared HTTP/3 SNI=%s Host=%s", r.TLS.ServerName, r.Host)
		}
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		select {
		case <-finish:
			_, _ = io.WriteString(w, "part")
		case <-r.Context().Done():
		}
	})
	startQUIC("127.0.0.2", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "second")
	})
	roots := x509.NewCertPool()
	roots.AddCert(tcp.Certificate())
	c, a := edgeTestClient(t, serverURL, roots, true, "shared")
	a.useH3 = true
	first, second := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	seedEdge(a.edge, edgeResult{first, 100 * time.Millisecond})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	get := func() *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint("/down/id/token"), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := get()
	defer resp.Body.Close()
	seedEdge(a.edge, edgeResult{second, 50 * time.Millisecond}, edgeResult{first, 100 * time.Millisecond})
	finishOnce.Do(func() { close(finish) })
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(body) != "firstpart" {
		t.Fatalf("active response body = %q, error = %v", body, err)
	}
	resp = get()
	defer resp.Body.Close()
	body, err = io.ReadAll(resp.Body)
	if err != nil || string(body) != "second" {
		t.Fatalf("new response body = %q, error = %v", body, err)
	}
}

func TestEdgeProbeStagesRunConcurrentlyOnSameTLSConnections(t *testing.T) {
	const count = 4
	var handshakes, heads atomic.Int32
	tlsReady, headReady := make(chan struct{}), make(chan struct{})
	handler := func(w http.ResponseWriter, r *http.Request) {
		if heads.Add(1) == count {
			close(headReady)
		}
		select {
		case <-headReady:
			w.WriteHeader(http.StatusMethodNotAllowed)
		case <-r.Context().Done():
		}
	}
	first := edgeTestServer(t, "127.0.0.1", "0", nil, handler)
	serverURL, port := edgeTestURL(first)
	for i := 2; i <= count; i++ {
		edgeTestServer(t, fmt.Sprintf("127.0.0.%d", i), port, nil, handler)
	}
	roots := x509.NewCertPool()
	roots.AddCert(first.Certificate())
	_, a := edgeTestClient(t, serverURL, roots, false, "session")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	a.base.TLSClientConfig.VerifyConnection = func(tls.ConnectionState) error {
		if handshakes.Add(1) == count {
			close(tlsReady)
		}
		select {
		case <-tlsReady:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var ips []netip.Addr
	for i := 1; i <= count; i++ {
		ips = append(ips, netip.AddrFrom4([4]byte{127, 0, 0, byte(i)}))
	}
	results := a.edge.probe(ctx, a.base.TLSClientConfig, ips)
	for _, r := range results {
		if !r.admitted() || r.tcp <= 0 || r.tls <= 0 || r.head <= 0 {
			t.Fatalf("probe stage did not complete: %+v", r)
		}
	}
	if handshakes.Load() != count || heads.Load() != count {
		t.Fatalf("handshakes=%d HEADs=%d, want %d of each", handshakes.Load(), heads.Load(), count)
	}
}

func TestActiveEdgeTunnelPreventsIdlePause(t *testing.T) {
	for _, sharing := range []string{"session", "shared"} {
		t.Run(sharing, func(t *testing.T) {
			targetListener := targetListener(t)
			targetAddr := targetListener.Addr().String()
			s, err := NewServer(ServerConfig{TunnelPath: "/tun", AllowTargets: []string{targetAddr}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			server := edgeTestServer(t, "127.0.0.1", "0", nil, s.ServeHTTP)
			serverURL, _ := edgeTestURL(server)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			c, a := edgeTestClient(t, serverURL, roots, false, sharing)
			c.cfg.Target = targetAddr
			ip := netip.MustParseAddr("127.0.0.1")
			seedEdge(a.edge, edgeResult{ip, time.Millisecond})

			local, peer := net.Pipe()
			defer peer.Close()
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = c.tunnelConn(ctx, local)
			}()
			defer func() { cancel(); <-done }()
			target := acceptTarget(t, targetListener)
			defer target.Close()
			a.edge.mu.Lock()
			previous := a.edge.activity
			a.edge.mu.Unlock()
			for range 3 {
				if a.edge.pause(&previous) || a.edge.selection().ip != ip {
					t.Fatal("an established tunnel paused edge selection")
				}
			}
			cancel()
			<-done
			if a.edge.pause(&previous) || !a.edge.pause(&previous) || a.edge.selection().ip.IsValid() {
				t.Fatal("scan did not pause after the tunnel closed")
			}
		})
	}
}
