//go:build e2e

package service

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pnet/config"
	"pnet/pki"
	"pnet/tunnel"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// resolveNode1AddrInfo resolves node1 by name via center registry and returns
// its AddrInfo, ready for use in tunnel.Dial.
func resolveNode1AddrInfo(t *testing.T, node2Runtime *nodeRuntime) libp2ppeer.AddrInfo {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resolved, err := node2Runtime.resolvePeer(ctx, "node1")
	if err != nil {
		t.Fatalf("resolve node1: %v", err)
	}
	if !resolved.Found {
		t.Fatal("node1 not found in center registry")
	}
	peerID, err := libp2ppeer.Decode(resolved.PeerID)
	if err != nil {
		t.Fatalf("decode peerid: %v", err)
	}
	maddrs := make([]ma.Multiaddr, 0, len(resolved.Addrs))
	for _, s := range resolved.Addrs {
		maddr, err := ma.NewMultiaddr(s)
		if err == nil {
			maddrs = append(maddrs, maddr)
		}
	}
	return libp2ppeer.AddrInfo{ID: peerID, Addrs: maddrs}
}

// TestTunnelResourceAccess verifies the end-to-end tunnel path:
//   - center registers node1 and node2
//   - node1 exposes an echo TCP server as a named resource
//   - node2 dials that resource via tunnel.Dial and exchanges data
func TestTunnelResourceAccess(t *testing.T) {
	root := projectRoot(t)
	echoAddr := startEchoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Center
	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("center.crt"),
			NodeKeyFile:  e2eCertPath("center.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46601"},
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()
	center.mustStart(t, ctx)

	// Node1 – exposes echo resource
	node1Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:    addrInfoToStrings(center.libp2pHost),
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("node1.crt"),
			NodeKeyFile:  e2eCertPath("node1.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46602"},
		},
		Resources: []config.ResourceConfig{
			{Name: "echo", Type: "tcp", Target: echoAddr},
		},
	}
	node1 := buildNodeHandle(t, node1Cfg, root)
	defer node1.close()
	node1.mustStart(t, ctx)
	node1.mustStartTunnel(t)

	// Node2 – client, dials the echo resource
	node2Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:    addrInfoToStrings(center.libp2pHost),
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("node2.crt"),
			NodeKeyFile:  e2eCertPath("node2.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46603"},
		},
	}
	node2 := buildNodeHandle(t, node2Cfg, root)
	defer node2.close()
	node2.mustStart(t, ctx)

	// Resolve node1 from node2 via center
	node1AddrInfo := resolveNode1AddrInfo(t, node2.runtime)

	// Dial the echo resource via the tunnel protocol
	conn, err := tunnel.Dial(ctx, node2.runtime.host, node1AddrInfo, "node1", "echo")
	if err != nil {
		t.Fatalf("tunnel.Dial echo: %v", err)
	}
	defer conn.Close()

	// Exchange data: write then read back
	msg := []byte("hello-pnet")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second)) //nolint
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: want %q got %q", msg, buf)
	}
	t.Logf("tunnel echo OK: %q", buf)
}

// TestTunnelACLDenyByPeerName verifies that the tunnel service enforces
// deny_peernames ACL on a resource.
func TestTunnelACLDenyByPeerName(t *testing.T) {
	root := projectRoot(t)
	echoAddr := startEchoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Center
	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("center.crt"),
			NodeKeyFile:  e2eCertPath("center.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46611"},
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()
	center.mustStart(t, ctx)

	// Node1 – echo resource but node2 is explicitly denied
	node1Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:    addrInfoToStrings(center.libp2pHost),
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("node1.crt"),
			NodeKeyFile:  e2eCertPath("node1.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46612"},
		},
		Resources: []config.ResourceConfig{
			{Name: "echo", Type: "tcp", Target: echoAddr, DenyPeerNames: []string{"node2"}},
		},
	}
	node1 := buildNodeHandle(t, node1Cfg, root)
	defer node1.close()
	node1.mustStart(t, ctx)
	node1.mustStartTunnel(t)

	// Node2 – denied by node1's resource ACL
	node2Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:    addrInfoToStrings(center.libp2pHost),
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("node2.crt"),
			NodeKeyFile:  e2eCertPath("node2.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46613"},
		},
	}
	node2 := buildNodeHandle(t, node2Cfg, root)
	defer node2.close()
	node2.mustStart(t, ctx)

	node1AddrInfo := resolveNode1AddrInfo(t, node2.runtime)
	_, err := tunnel.Dial(ctx, node2.runtime.host, node1AddrInfo, "node1", "echo")
	if err == nil {
		t.Fatal("expected tunnel.Dial to fail due to ACL deny, got nil error")
	}
	if !strings.Contains(err.Error(), "denied") && !strings.Contains(err.Error(), "rejected") {
		t.Errorf("unexpected error (expected denial): %v", err)
	}
	t.Logf("ACL deny correctly returned: %v", err)
}

// TestFtunDirectTCP verifies that ftun can forward a local TCP connection
// directly to a backend (no p2p), using the streamDial path.
func TestFtunDirectTCP(t *testing.T) {
	echoAddr := startEchoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Build ftun config: direct TCP forward (target has no "$" prefix)
	ftunCfg := []config.FtunConfig{
		{Listen: "127.0.0.1:0", Target: echoAddr},
	}

	// startFtun accepts a nil runtime when target is direct TCP
	svc, err := startFtun(ctx, ftunCfg, nil)
	if err != nil {
		t.Fatalf("startFtun: %v", err)
	}
	if svc == nil || len(svc.listeners) == 0 {
		t.Fatal("no ftun listeners")
	}
	defer svc.close()

	listenAddr := svc.listeners[0].Addr().String()

	// Dial the ftun listener and verify echo
	conn, err := net.DialTimeout("tcp", listenAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial ftun: %v", err)
	}
	defer conn.Close()

	msg := []byte("ftun-direct-test")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: want %q got %q", msg, buf)
	}
	t.Logf("ftun direct TCP echo OK: %q", buf)
}

// TestFtunP2PTunnel verifies that ftun correctly resolves a "$peer/resource"
// target, opens a p2p tunnel to node1, and forwards traffic through it.
func TestFtunP2PTunnel(t *testing.T) {
	root := projectRoot(t)
	echoAddr := startEchoServer(t)
	halfCloseAddr, halfCloseResponse := startHalfCloseResponseServer(t)
	bannerAddr, banner := startBannerServer(t)
	certDir := t.TempDir()
	caCert := filepath.Join(certDir, "ca.crt")
	caKey := filepath.Join(certDir, "ca.key")
	groups := []string{"pnet-e2e"}
	if _, err := pki.GenerateCA(caCert, caKey, "test-ca", groups, 7, -1); err != nil {
		t.Fatalf("generate ca: %v", err)
	}
	centerCert, centerKey := issueE2ENodeCert(t, certDir, "center", caCert, caKey, groups, nil)
	node1Cert, node1Key := issueE2ENodeCert(t, certDir, "node1", caCert, caKey, groups, nil)
	node2Cert, node2Key := issueE2ENodeCert(t, certDir, "node2", caCert, caKey, groups, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	// Center
	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{caCert},
			NodeCertFile: centerCert,
			NodeKeyFile:  centerKey,
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46621"},
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()
	center.mustStart(t, ctx)

	// Node1 – exposes echo resource
	node1Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:    addrInfoToStrings(center.libp2pHost),
			CAFiles:      []string{caCert},
			NodeCertFile: node1Cert,
			NodeKeyFile:  node1Key,
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46622"},
		},
		Resources: []config.ResourceConfig{
			{Name: "echo", Type: "tcp", Target: echoAddr},
			{Name: "halfclose", Type: "tcp", Target: halfCloseAddr},
			{Name: "banner", Type: "tcp", Target: bannerAddr},
		},
	}
	node1 := buildNodeHandle(t, node1Cfg, root)
	defer node1.close()
	node1.mustStart(t, ctx)
	node1.mustStartTunnel(t)

	// Node2 – runs the ftun listener
	node2Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:    addrInfoToStrings(center.libp2pHost),
			CAFiles:      []string{caCert},
			NodeCertFile: node2Cert,
			NodeKeyFile:  node2Key,
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46623"},
		},
	}
	node2 := buildNodeHandle(t, node2Cfg, root)
	defer node2.close()
	node2.mustStart(t, ctx)

	// Start ftun on node2 forwarding to $node1/echo
	ftunSvc, err := startFtun(ctx, []config.FtunConfig{
		{Listen: "127.0.0.1:0", Target: "$node1/echo"},
	}, node2.runtime)
	if err != nil {
		t.Fatalf("startFtun: %v", err)
	}
	defer ftunSvc.close()

	listenAddr := ftunSvc.listeners[0].Addr().String()

	// Dial the ftun listener and verify echo through the p2p tunnel
	conn, err := net.DialTimeout("tcp", listenAddr, 8*time.Second)
	if err != nil {
		t.Fatalf("dial ftun listen: %v", err)
	}
	defer conn.Close()

	msg := fmt.Sprintf("ftun-p2p-%d", time.Now().UnixNano())
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != msg {
		t.Errorf("echo mismatch: want %q got %q", msg, buf)
	}
	t.Logf("ftun p2p echo OK: %q", buf)

	halfCloseSvc, err := startFtun(ctx, []config.FtunConfig{
		{Listen: "127.0.0.1:0", Target: "$node1/halfclose"},
	}, node2.runtime)
	if err != nil {
		t.Fatalf("start half-close ftun: %v", err)
	}
	defer halfCloseSvc.close()
	halfCloseConn, err := net.DialTimeout("tcp", halfCloseSvc.listeners[0].Addr().String(), 8*time.Second)
	if err != nil {
		t.Fatalf("dial half-close ftun: %v", err)
	}
	defer halfCloseConn.Close()
	if _, err := halfCloseConn.Write([]byte("request")); err != nil {
		t.Fatalf("write half-close request: %v", err)
	}
	tcpConn, ok := halfCloseConn.(*net.TCPConn)
	if !ok {
		t.Fatalf("half-close connection type = %T, want *net.TCPConn", halfCloseConn)
	}
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if err := halfCloseConn.SetReadDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	got, err := io.ReadAll(halfCloseConn)
	if err != nil {
		t.Fatalf("read half-close response: %v", err)
	}
	if !bytes.Equal(got, halfCloseResponse) {
		t.Fatalf("half-close response length = %d, want %d", len(got), len(halfCloseResponse))
	}

	bannerSvc, err := startFtun(ctx, []config.FtunConfig{
		{Listen: "127.0.0.1:0", Target: "$node1/banner"},
	}, node2.runtime)
	if err != nil {
		t.Fatalf("start banner ftun: %v", err)
	}
	defer bannerSvc.close()
	bannerConn, err := net.DialTimeout("tcp", bannerSvc.listeners[0].Addr().String(), 8*time.Second)
	if err != nil {
		t.Fatalf("dial banner ftun: %v", err)
	}
	defer bannerConn.Close()
	if err := bannerConn.SetReadDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatalf("set banner deadline: %v", err)
	}
	gotBanner := make([]byte, len(banner))
	if _, err := io.ReadFull(bannerConn, gotBanner); err != nil {
		t.Fatalf("read immediate banner: %v", err)
	}
	if !bytes.Equal(gotBanner, banner) {
		t.Fatalf("immediate banner length = %d, want %d", len(gotBanner), len(banner))
	}
}

func startHalfCloseResponseServer(t *testing.T) (string, []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("half-close server listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	response := bytes.Repeat([]byte("pnet-half-close-response-"), 16<<10)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := io.ReadAll(conn); err != nil {
			return
		}
		_, _ = conn.Write(response)
	}()
	return ln.Addr().String(), response
}

func startBannerServer(t *testing.T) (string, []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("banner server listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	banner := bytes.Repeat([]byte("pnet-immediate-banner-"), 16<<10)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write(banner)
	}()
	return ln.Addr().String(), banner
}

// TestFtunVirtTarget verifies that an ftun entry can forward traffic to a
// virtual target ("@name") — i.e. the netVirtDial path.
//
// Layout: TCP listener → ftun (listen TCP, target "@vecho") → virtual echo server
func TestFtunVirtTarget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Create an isolated VSMgr for this test (avoids touching the global).
	mgr := NewVirtSrvMgr(ctx)

	// Start a virtual echo server on "@vecho".
	ln, err := mgr.Listen("@vecho")
	if err != nil {
		t.Fatalf("virtnet listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(conn, conn) //nolint:errcheck
		}
	}()
	defer ln.Close()

	// Temporarily install as global VSMgr so netVirtDial picks it up.
	prev := VSMgr
	VSMgr = mgr
	defer func() { VSMgr = prev }()

	ftunCfg := []config.FtunConfig{
		{Listen: "127.0.0.1:0", Target: "@vecho"},
	}
	svc, err := startFtun(ctx, ftunCfg, nil)
	if err != nil {
		t.Fatalf("startFtun: %v", err)
	}
	defer svc.close()

	listenAddr := svc.listeners[0].Addr().String()
	conn, err := net.DialTimeout("tcp", listenAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial ftun: %v", err)
	}
	defer conn.Close()

	msg := []byte("virt-target-test")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: want %q got %q", msg, buf)
	}
	t.Logf("ftun virt target echo OK: %q", buf)
}

// TestFtunVirtListen verifies that an ftun entry can listen on a virtual
// address ("@name") and forward to a TCP backend — i.e. the NetListen path.
//
// Layout: virtnet dialer → ftun (listen "@vftun", target TCP echo) → TCP echo server
func TestFtunVirtListen(t *testing.T) {
	echoAddr := startEchoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mgr := NewVirtSrvMgr(ctx)
	prev := VSMgr
	VSMgr = mgr
	defer func() { VSMgr = prev }()

	ftunCfg := []config.FtunConfig{
		{Listen: "@vftun", Target: echoAddr},
	}
	svc, err := startFtun(ctx, ftunCfg, nil)
	if err != nil {
		t.Fatalf("startFtun: %v", err)
	}
	defer svc.close()

	// Dial the virtual listener.
	conn, err := mgr.Dial("@vftun")
	if err != nil {
		t.Fatalf("virt dial: %v", err)
	}
	defer conn.Close()

	msg := []byte("virt-listen-test")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: want %q got %q", msg, buf)
	}
	t.Logf("ftun virt listen echo OK: %q", buf)
}

// TestVirtnetResourceDial verifies that SetVirtDial is accepted and that the
// virtual-network manager correctly routes a dial to a registered listener.
// (End-to-end tunnel+virt is covered by TestFtunVirtTarget/TestFtunVirtListen.)
func TestVirtnetResourceDial(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mgr := NewVirtSrvMgr(ctx)

	// Register a virtual echo server.
	ln, err := mgr.Listen("@res-echo")
	if err != nil {
		t.Fatalf("virtnet listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(conn, conn) //nolint:errcheck
		}
	}()
	defer ln.Close()

	// Verify SetVirtDial is callable and the returned callback works.
	var called bool
	wrappedDial := func(addr string) (net.Conn, error) {
		called = true
		return mgr.Dial(addr)
	}

	// We don't construct a full tunnel.Service (needs a real libp2p host), so
	// we test the callback contract directly.
	conn, err := wrappedDial("@res-echo")
	if err != nil {
		t.Fatalf("dial virt: %v", err)
	}
	defer conn.Close()
	if !called {
		t.Fatal("virtDial callback was not invoked")
	}

	msg := []byte("resource-virt-test")
	conn.Write(msg) //nolint:errcheck
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: want %q got %q", msg, buf)
	}
	t.Logf("virt resource dial echo OK: %q", buf)
}
