//go:build e2e

package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"pnet/config"
	"pnet/pki"
	"pnet/relaysvc"
	"pnet/tunnel"
	"pnet/webui"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	circuitv2client "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	"github.com/libp2p/go-libp2p/p2p/protocol/identify"
	ma "github.com/multiformats/go-multiaddr"
)

func TestNodeConnectionsFromRemotePerspective(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := func(name string, boot ...string) *nodeHandle {
		cfg := &config.Config{}
		configureE2ECerts(cfg, name)
		if name == "admin" {
			cfg.P2P.NodeCertFile, cfg.P2P.NodeKeyFile = issueE2ENodeCert(t, t.TempDir(), name,
				e2eCertPath("ca.crt"), e2eCertPath("ca.key"), []string{"pnet-e2e"}, []string{"config-admin"})
		}
		cfg.P2P.ListenAddrs = []string{"/ip4/127.0.0.1/tcp/0"}
		cfg.P2P.BootAddrs = boot
		h := buildNodeHandle(t, cfg, projectRoot(t))
		t.Cleanup(h.close)
		h.mustStart(t, ctx)
		return h
	}
	admin := start("admin")
	ui := &webuiBackend{runtime: admin.runtime}
	empty, err := ui.NodeConnections(ctx, "admin")
	if err != nil || empty.Connections == nil || len(empty.Connections) != 0 {
		t.Fatalf("local snapshot = %+v, %v", empty, err)
	}

	a := start("node1", addrInfoToStrings(admin.libp2pHost)...)
	b := start("node2", addrInfoToStrings(a.libp2pHost)...)
	waitForRegistryRecord(t, a.runtime.registry, "node2", 5*time.Second)
	snap, err := ui.NodeConnections(ctx, "node1")
	if err != nil {
		t.Fatal(err)
	}
	if snap.PeerName != "node1" || len(snap.Connections) != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	for _, c := range snap.Connections {
		if c.OpenedAt.IsZero() || c.RemoteAddr == "" || c.LocalAddr == "" || c.Transport != "tcp" {
			t.Fatalf("missing connection details: %+v", c)
		}
		switch c.PeerName {
		case "node2":
			if c.Direction != "Inbound" || c.PeerID != b.libp2pHost.ID().String() {
				t.Fatalf("node2 connection: %+v", c)
			}
		case "admin":
			if c.Direction != "Outbound" {
				t.Fatalf("admin connection: %+v", c)
			}
		default:
			t.Fatalf("unexpected peer: %+v", c)
		}
	}
	local, err := ui.NodeConnections(ctx, "admin")
	if err != nil || len(local.Connections) != 1 || local.Connections[0].PeerName != "node1" {
		t.Fatalf("query dialed an unrelated peer: %+v %v", local, err)
	}

	// Query a mesh-only peer using addresses learned from node1.
	waitForRegistryRecord(t, admin.runtime.registry, "node2", 5*time.Second)
	remote, err := ui.NodeConnections(ctx, "node2")
	if err != nil || remote.PeerID != b.libp2pHost.ID().String() || len(remote.Connections) != 2 {
		t.Fatalf("registry query: %+v %v", remote, err)
	}

	regular := &webuiBackend{runtime: b.runtime}
	if _, err := regular.NodeConnections(ctx, "node1"); !errors.Is(err, webui.ErrForbidden) {
		t.Fatalf("non-admin query: %v", err)
	}
	// The protocol handler must enforce the role independently of the Web UI.
	s, err := b.libp2pHost.NewStream(ctx, a.libp2pHost.ID(), connectionsProtocolID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(3 * time.Second))
	var reply connectionsReply
	if err := json.NewDecoder(s).Decode(&reply); err != nil || !reply.Denied || reply.Snapshot != nil {
		t.Fatalf("non-admin stream: %+v %v", reply, err)
	}

	// A boot peer can still participate in config sync, but diagnostics
	// require explicit control access when an ACL is configured.
	a.runtime.policyMu.Lock()
	a.runtime.acl = &config.ACLConfig{DefaultPolicy: config.ACLDefaultDeny}
	a.runtime.policyMu.Unlock()
	if _, err := ui.NodeConnections(ctx, "node1"); !errors.Is(err, webui.ErrForbidden) {
		t.Fatalf("control denied: %v", err)
	}

	admin.runtime.registry.upsert(registryRecord{
		PeerName: "spoofed",
		PeerID:   a.libp2pHost.ID().String(),
		Addrs:    addrInfoToStrings(a.libp2pHost),
	})
	waitForRegistryRecord(t, admin.runtime.registry, "spoofed", 5*time.Second)
	if _, err := ui.NodeConnections(ctx, "spoofed"); err == nil ||
		!strings.Contains(err.Error(), "无法验证节点 spoofed 的身份") {
		t.Fatalf("registry spoof: %v", err)
	}

	// Failure of one observer cannot disclose its snapshot, even though the
	// reachable side still has a connection to that peer.
	comparison, err := ui.NodeConnectionPair(ctx, "node1", "node2")
	if err != nil || comparison.Observer.Status != "denied" || comparison.Observer.PeerID != "" ||
		comparison.Observer.PathInfo != nil || comparison.Target.Status != "ok" || len(comparison.Rows) != 1 ||
		comparison.Rows[0].Observer != nil || comparison.Rows[0].Target == nil {
		t.Fatalf("partially denied pair: %+v %v", comparison, err)
	}

	b.libp2pHost.RemoveStreamHandler(pathInfoProtocolID)
	b.libp2pHost.SetStreamHandler(connectionsProtocolID, func(s network.Stream) {
		defer s.Close()
		old := b.runtime.connectionSnapshot()
		for i := range old.Connections {
			row := &old.Connections[i]
			*row = webui.PeerConnection{NodeConn: row.NodeConn, PeerName: row.PeerName, PeerID: row.PeerID, OpenedAt: row.OpenedAt, Streams: row.Streams}
		}
		writeJSON(s, connectionsReply{Snapshot: &old})
	})
	waitUntil(t, 2*time.Second, "comparison read cooldown", func() bool {
		return time.Since(comparison.Target.CollectedAt) > comparisonFetchInterval
	})
	comparison, err = ui.NodeConnectionPair(ctx, "node1", "node2")
	if err != nil || comparison.Target.Status != "ok" || comparison.Target.PathInfoStatus != "unsupported" ||
		len(comparison.Rows) != 1 || comparison.Rows[0].Status != "old_peer" {
		t.Fatalf("old observer fallback: %+v %v", comparison, err)
	}
	b.libp2pHost.RemoveStreamHandler(connectionsProtocolID)
	queryStart := time.Now()
	waitUntil(t, 2*time.Second, "old observer read cooldown", func() bool {
		return time.Since(queryStart) > comparisonFetchInterval
	})
	comparison, err = ui.NodeConnectionPair(ctx, "node1", "node2")
	if err != nil || comparison.Target.Status != "unsupported" || comparison.Target.PathInfo != nil || len(comparison.Rows) != 0 {
		t.Fatalf("observer without v1 diagnostics: %+v %v", comparison, err)
	}
}

func TestConnectionPairAcrossWebSocketTLSProxies(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dir := t.TempDir()
	caCert, caKey := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "connection-fixture-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	start := func(name string, days int, roles []string, resources []config.ResourceConfig) *nodeHandle {
		t.Helper()
		key, crt := filepath.Join(dir, name+".key"), filepath.Join(dir, name+".crt")
		if _, err := pki.IssueNodeCert(key, crt, name, []string{"fixture"}, caCert, caKey, days, roles); err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{
			P2P: config.P2PConfig{
				CAFiles: []string{caCert}, NodeCertFile: crt, NodeKeyFile: key,
				ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0/ws", "/ip4/127.0.0.1/udp/0/quic-v1"},
			},
			Resources: resources,
		}
		h := buildNodeHandle(t, cfg, projectRoot(t))
		t.Cleanup(h.close)
		h.mustStart(t, ctx)
		return h
	}
	a := start("fixture-a", 1, []string{"config-admin"}, nil)
	b := start("fixture-b", 2, nil, []config.ResourceConfig{{Name: "echo", Type: "tcp", Target: startEchoServer(t)}})
	b.runtime.tunnelSvc = tunnel.New(b.runtime.streamHost, b.runtime.cfg.Resources, b.runtime.verifiedPeers.VerifiedIdentity)

	aProxy := newGatedWebSocketProxy(t, a.libp2pHost.Addrs())
	bProxy := newGatedWebSocketProxy(t, b.libp2pHost.Addrs())
	t.Cleanup(func() {
		_ = a.libp2pHost.Network().ClosePeer(b.libp2pHost.ID())
	})
	aInfo := peer.AddrInfo{ID: a.libp2pHost.ID(), Addrs: []ma.Multiaddr{aProxy.addr}}
	bInfo := peer.AddrInfo{ID: b.libp2pHost.ID(), Addrs: []ma.Multiaddr{bProxy.addr}}
	type dialResult struct {
		path string
		err  error
	}
	errs := make(chan dialResult, 3)
	go func() { errs <- dialResult{"A → B proxy", a.libp2pHost.Connect(ctx, bInfo)} }()
	go func() { errs <- dialResult{"B → A proxy", b.libp2pHost.Connect(ctx, aInfo)} }()
	for _, arrive := range []<-chan struct{}{aProxy.arrived, bProxy.arrived} {
		select {
		case <-arrive:
		case result := <-errs:
			t.Fatalf("%s finished before proxy received request: %v", result.path, result.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	// Start an ordinary QUIC handshake while the two WS dials are still in
	// flight. A separate network dial request can enter the same swarm round.
	quicAddr := findFixtureAddr(t, b.libp2pHost.Addrs(), "quic-v1")
	a.libp2pHost.Peerstore().AddAddr(bInfo.ID, quicAddr, time.Minute)
	go func() {
		_, err := a.libp2pHost.Network().DialPeer(ctx, bInfo.ID)
		errs <- dialResult{"A → B QUIC", err}
	}()
	waitUntil(t, 4*time.Second, "QUIC connection while WS upgrades are held", func() bool {
		return slices.ContainsFunc(a.libp2pHost.Network().ConnsToPeer(bInfo.ID), func(c network.Conn) bool {
			return c.ConnState().Transport == "quic-v1"
		})
	})
	aProxy.unblock()
	bProxy.unblock()
	var dialErrors []dialResult
	for range 3 {
		if result := <-errs; result.err != nil {
			dialErrors = append(dialErrors, result)
		}
	}

	waitUntil(t, 4*time.Second, fmt.Sprintf("two paired WS links and one paired QUIC link (dial returns: %+v)", dialErrors), func() bool {
		return len(connectionKeys(a.runtime, bInfo.ID)) == 3 && len(connectionKeys(b.runtime, aInfo.ID)) == 3
	})
	keys := connectionKeys(a.runtime, bInfo.ID)
	for _, c := range b.libp2pHost.Network().ConnsToPeer(aInfo.ID) {
		other := keys[b.runtime.diagnostics.connectionState(c).pair]
		if other == nil || other.Stat().Direction == c.Stat().Direction {
			t.Fatalf("missing corresponding connection for %v", c)
		}
	}

	// Keep a negotiated tunnel and a control stream open while snapshots are
	// collected. Only the successful tunnel contributes business evidence.
	tunnelConn, err := tunnel.Dial(ctx, a.runtime.streamHost, bInfo, "fixture-b", "echo")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnelConn.Close()
	_ = tunnelConn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.WriteString(tunnelConn, "echo"); err != nil {
		t.Fatal(err)
	}
	var echoed [4]byte
	if _, err := io.ReadFull(tunnelConn, echoed[:]); err != nil || string(echoed[:]) != "echo" {
		t.Fatalf("echo = %q, %v", echoed, err)
	}
	releaseControl := make(chan struct{})
	endControl := sync.OnceFunc(func() { close(releaseControl) })
	defer endControl()
	b.libp2pHost.SetStreamHandler("/pnet/fixture-control/1.0.0", func(s network.Stream) {
		defer s.Close()
		_, _ = s.Write([]byte{1})
		<-releaseControl
	})
	controlStream, err := a.libp2pHost.NewStream(ctx, bInfo.ID, "/pnet/fixture-control/1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	defer controlStream.Close()
	_ = controlStream.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(controlStream, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}

	ui := &webuiBackend{runtime: a.runtime}
	out, err := ui.NodeConnectionPair(ctx, "fixture-a", "fixture-b")
	if err != nil || out.Observer.Status != "ok" || out.Target.Status != "ok" || len(out.Rows) != 3 || out.SampleDeltaMS == nil {
		t.Fatalf("connection pair: %+v %v", out, err)
	}
	wsRows, businessRows := 0, 0
	for _, row := range out.Rows {
		if row.Status != "paired" || row.Observer == nil || row.Target == nil ||
			row.Observer.PairKey != "" || row.Target.PairKey != "" || row.Observer.Direction == row.Target.Direction ||
			row.Observer.DCUtRTrigger != "ineligible" || row.Target.DCUtRTrigger != "ineligible" {
			t.Fatalf("paired row: %+v", row)
		}
		if row.Note == "ws_tls_boundary" {
			wsRows++
			if row.Observer.RemoteAddr == row.Target.LocalAddr || row.Observer.LocalAddr == row.Target.RemoteAddr {
				t.Fatalf("proxy socket addresses appeared to be reversed: %+v %+v", row.Observer, row.Target)
			}
		}
		if row.Observer.Business.Tunnel.Outbound == 1 {
			businessRows++
			if row.Observer.StreamClasses.Tunnel.Outbound != 1 ||
				row.Target.Business.Tunnel.Inbound != 1 || row.Target.StreamClasses.Tunnel.Inbound != 1 ||
				row.Observer.Business.LastOutbound.IsZero() {
				t.Fatalf("business evidence did not agree: %+v %+v", row.Observer, row.Target)
			}
		}
		if row.Observer.ConnRef == a.runtime.diagnostics.ref(controlStream.Conn()) &&
			row.Observer.StreamClasses.Control.Outbound < 1 {
			t.Fatalf("control stream was missing from actual connection: %+v", row.Observer)
		}
	}
	if wsRows != 2 || businessRows != 1 || out.Observer.PathInfo == nil || out.Target.PathInfo == nil ||
		out.Observer.PathInfo.DCUtRHistory != "unknown" || out.Target.PathInfo.DCUtRHistory != "unknown" {
		t.Fatalf("unexpected path evidence: %+v", out)
	}

	_ = tunnelConn.Close()
	_ = controlStream.Close()
	endControl()
	waitUntil(t, 3*time.Second, "successful-flow counter release", func() bool {
		for _, row := range a.runtime.connectionSnapshot().Connections {
			if row.PeerID == bInfo.ID.String() && row.Business != nil &&
				row.Business.Tunnel.Outbound == 0 && !row.Business.LastOutbound.IsZero() {
				return true
			}
		}
		return false
	})
	_ = a.libp2pHost.Network().ClosePeer(bInfo.ID)
	waitUntil(t, 3*time.Second, "disconnect cleanup", func() bool {
		return len(a.libp2pHost.Network().ConnsToPeer(bInfo.ID)) == 0 &&
			len(b.libp2pHost.Network().ConnsToPeer(aInfo.ID)) == 0
	})
	reconnect := peer.AddrInfo{ID: bInfo.ID, Addrs: []ma.Multiaddr{quicAddr}}
	if err := a.libp2pHost.Connect(ctx, reconnect); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 3*time.Second, "fresh paired key", func() bool {
		for key := range connectionKeys(a.runtime, bInfo.ID) {
			if keys[key] != nil {
				t.Fatalf("reconnected socket reused pair key %s", key)
			}
			return true
		}
		return false
	})
}

type gatedWebSocketProxy struct {
	addr    ma.Multiaddr
	arrived <-chan struct{}
	unblock func()
}

func newGatedWebSocketProxy(t *testing.T, addrs []ma.Multiaddr) gatedWebSocketProxy {
	t.Helper()
	ws := findFixtureAddr(t, addrs, "ws")
	port, err := ws.ValueForProtocol(ma.P_TCP)
	if err != nil {
		t.Fatal(err)
	}
	target := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", port)}
	proxy := httputil.NewSingleHostReverseProxy(target)
	release := make(chan struct{})
	arrived := make(chan struct{})
	signal := sync.OnceFunc(func() { close(arrived) })
	unblock := sync.OnceFunc(func() { close(release) })
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signal()
		select {
		case <-release:
			proxy.ServeHTTP(w, r)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	t.Cleanup(unblock)
	listenPort := server.Listener.Addr().(*net.TCPAddr).Port
	addr := ma.StringCast("/ip4/127.0.0.1/tcp/" + strconv.Itoa(listenPort) + "/tls/ws")
	return gatedWebSocketProxy{addr: addr, arrived: arrived, unblock: unblock}
}

func findFixtureAddr(t *testing.T, addrs []ma.Multiaddr, layer string) ma.Multiaddr {
	t.Helper()
	for _, addr := range addrs {
		if addressLayer(addr) == layer {
			return addr
		}
	}
	t.Fatalf("no %s address in %v", layer, addrs)
	return nil
}

func connectionKeys(r *nodeRuntime, id peer.ID) map[string]network.Conn {
	keys := make(map[string]network.Conn)
	for _, c := range r.host.Network().ConnsToPeer(id) {
		if pair := r.diagnostics.connectionState(c).pair; pair != "" {
			keys[pair] = c
		}
	}
	return keys
}

// Advertised fixture DNS names exercise the native public-candidate gate;
// the resolver returns only the explicit loopback binding and does no I/O.
type diagnosticsFixtureResolver struct{}

func (diagnosticsFixtureResolver) ResolveDNSAddr(context.Context, peer.ID, ma.Multiaddr, int, int) ([]ma.Multiaddr, error) {
	return nil, errors.New("DNSADDR unavailable in fixture")
}

func (diagnosticsFixtureResolver) ResolveDNSComponent(_ context.Context, addr ma.Multiaddr, _ int) ([]ma.Multiaddr, error) {
	name, err := addr.ValueForProtocol(ma.P_DNS4)
	if err != nil || name != "dcutr-fixture.example.com" {
		return nil, errors.New("unexpected fixture DNS name")
	}
	_, rest := ma.SplitFirst(addr)
	return []ma.Multiaddr{ma.Join(ma.StringCast("/ip4/127.0.0.1"), rest)}, nil
}

type diagnosticsFixtureFilter struct {
	local []ma.Multiaddr
}

func (f diagnosticsFixtureFilter) FilterLocal(peer.ID, []ma.Multiaddr) []ma.Multiaddr {
	return f.local
}

func (diagnosticsFixtureFilter) FilterRemote(_ peer.ID, addrs []ma.Multiaddr) []ma.Multiaddr {
	return addrs
}

func TestConnectionDiagnosticsNativeDCUtR(t *testing.T) {
	for _, scenario := range []struct {
		name              string
		initiatorPrepared bool
		responderPrepared bool
		publicResponder   bool
		directBefore      bool
		result            string
	}{
		{name: "no public candidate", responderPrepared: true, result: "unknown"},
		{name: "direct already exists", initiatorPrepared: true, responderPrepared: true, directBefore: true, result: "unknown"},
		{name: "preliminary direct dial", initiatorPrepared: true, responderPrepared: true, publicResponder: true, result: "direct"},
		{name: "unsupported responder", initiatorPrepared: true, result: "protocol_error"},
		{name: "successful coordination", initiatorPrepared: true, responderPrepared: true, result: "coordination"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			dir := t.TempDir()
			ca, caKey := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
			if _, err := pki.GenerateCA(ca, caKey, "dcutr-fixture-ca", nil, 1, -1); err != nil {
				t.Fatal(err)
			}

			start := func(name string, public bool) *nodeRuntime {
				t.Helper()
				key, cert := filepath.Join(dir, name+".key"), filepath.Join(dir, name+".crt")
				if _, err := pki.IssueNodeCert(key, cert, name, []string{"dcutr"}, ca, caKey, 1, nil); err != nil {
					t.Fatal(err)
				}
				cfg := &config.Config{P2P: config.P2PConfig{
					CAFiles: []string{ca}, NodeCertFile: cert, NodeKeyFile: key,
				}}
				identity, err := pki.VerifyCertificate(pki.VerifyOptions{CertFile: cert, KeyFile: key, CAFiles: []string{ca}})
				if err != nil {
					t.Fatal(err)
				}
				privateKey, err := pki.Libp2pPrivateKeyFromFile(key)
				if err != nil {
					t.Fatal(err)
				}
				security, err := newHostSecurity(cfg, privateKey)
				if err != nil {
					t.Fatal(err)
				}
				opts, verified, err := hostOptions(cfg, privateKey, true, security)
				if err != nil {
					t.Fatal(err)
				}
				opts = append(opts, libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"),
					libp2p.EnableRelay(), libp2p.MultiaddrResolver(diagnosticsFixtureResolver{}))
				if public {
					opts = append(opts, libp2p.AddrsFactory(func(addrs []ma.Multiaddr) []ma.Multiaddr {
						for _, a := range addrs {
							if addressLayer(a) == "quic-v1" {
								_, rest := ma.SplitFirst(a)
								return append(slices.Clone(addrs), ma.Join(ma.StringCast("/dns4/dcutr-fixture.example.com"), rest))
							}
						}
						return addrs
					}))
				}
				h, err := libp2p.New(opts...)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = h.Close() })
				r := newNodeRuntime(cfg, h, identity.Identity, verified)
				r.localCerts = security.certs
				r.revocations = security.revocations
				security.setInboundChecker(r.allowUpgradedInboundConn)
				if err := r.start(ctx); err != nil {
					t.Fatal(err)
				}
				return r
			}
			relay := start("fixture-relay", false)
			if _, err := relaysvc.Start(relay.host, config.RelayServiceConfig{Enabled: true}); err != nil {
				t.Fatal(err)
			}
			// The automatic initiator has the inbound relay connection.
			initiator := start("fixture-initiator", false)
			responder := start("fixture-responder", scenario.publicResponder)
			enable := func(r *nodeRuntime, prepared bool) *holepunch.Service {
				t.Helper()
				ids := r.host.(interface{ IDService() identify.IDService }).IDService()
				local := findFixtureAddr(t, r.host.Addrs(), "quic-v1")
				public := func() []ma.Multiaddr {
					if prepared {
						// The fixture's loopback targets travel through the
						// native CONNECT filter after readiness is enabled.
						return []ma.Multiaddr{ma.StringCast("/dns4/dcutr-fixture.example.com/udp/1/quic-v1")}
					}
					return nil
				}
				svc, err := holepunch.NewService(r.host, ids, public, holepunch.WithTracer(r.diagnostics),
					holepunch.DirectDialTimeout(time.Second), holepunch.WithAddrFilter(diagnosticsFixtureFilter{local: []ma.Multiaddr{local}}))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = svc.Close() })
				if prepared {
					waitUntil(t, 3*time.Second, "DCUtR advertised", func() bool {
						return slices.Contains(r.host.Mux().Protocols(), holepunch.Protocol)
					})
					// DirectConnect waits for installation of the native
					// notification handler, which follows advertisement.
					_ = svc.DirectConnect(r.host.ID())
				}
				return svc
			}
			initiatorService := enable(initiator, scenario.initiatorPrepared)
			enable(responder, scenario.responderPrepared)
			if scenario.directBefore {
				info := peer.AddrInfo{ID: responder.host.ID(), Addrs: []ma.Multiaddr{findFixtureAddr(t, responder.host.Addrs(), "quic-v1")}}
				if err := initiator.host.Connect(ctx, info); err != nil {
					t.Fatal(err)
				}
			}
			relayAddr := findFixtureAddr(t, relay.host.Addrs(), "tcp")
			relayInfo := peer.AddrInfo{ID: relay.host.ID(), Addrs: []ma.Multiaddr{relayAddr}}
			if _, err := circuitv2client.Reserve(ctx, initiator.host, relayInfo); err != nil {
				t.Fatal(err)
			}

			circuit := ma.StringCast(fmt.Sprintf("%s/p2p/%s/p2p-circuit", relayAddr, relay.host.ID()))
			if scenario.directBefore {
				// Exercise the native entry point directly because ordinary
				// Swarm dialing reuses the already connected direct path.
				if err := initiatorService.DirectConnect(responder.host.ID()); err != nil {
					t.Fatal(err)
				}
				probe := initiator.localPathInfo(responder.host.ID())
				if probe.DCUtRHistory != "unknown" {
					t.Fatalf("existing direct connection fabricated native events: %+v", probe)
				}
				return
			}
			relayCtx := network.WithAllowLimitedConn(ctx, "dcutr fixture")
			if scenario.result == "coordination" {
				// Use QUIC for the direct coordination target, while the
				// explicitly supplied relay route stays TCP.
				for _, r := range []*nodeRuntime{initiator, responder} {
					closeListener := r.host.Network().(interface{ ListenClose(...ma.Multiaddr) })
					closeListener.ListenClose(findFixtureAddr(t, r.host.Addrs(), "tcp"))
				}
			}
			if err := responder.host.Connect(relayCtx, peer.AddrInfo{ID: initiator.host.ID(), Addrs: []ma.Multiaddr{circuit}}); err != nil {
				t.Fatal(err)
			}

			if scenario.result == "unknown" {
				info := initiator.localPathInfo(responder.host.ID())
				if info.DCUtRHistory != "unknown" || slices.Contains(initiator.host.Mux().Protocols(), holepunch.Protocol) {
					t.Fatalf("disabled readiness inferred an attempt: %+v", info)
				}
				return
			}
			wantKind, wantResult := holepunch.EndHolePunchEvtT, "success"
			switch scenario.result {
			case "direct":
				wantKind = holepunch.DirectDialEvtT
			case "protocol_error":
				wantKind, wantResult = holepunch.ProtocolErrorEvtT, "protocol_error"
			}
			waitUntil(t, 5*time.Second, "native "+wantKind, func() bool {
				info := initiator.localPathInfo(responder.host.ID())
				event := slices.ContainsFunc(info.Events, func(e webui.PathEventEvidence) bool {
					return e.Kind == wantKind && e.Result == wantResult && e.ConnRef == ""
				})
				if !event || scenario.result == "protocol_error" {
					return event
				}
				return slices.ContainsFunc(initiator.host.Network().ConnsToPeer(responder.host.ID()), func(conn network.Conn) bool {
					return !conn.Stat().Limited && conn.ConnState().Transport == "quic-v1"
				})
			})
		})
	}
}
