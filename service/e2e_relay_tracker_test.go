//go:build e2e

package service

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"pnet/config"
	"pnet/tunnel"

	libp2phost "github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	circuitv2client "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	libp2pping "github.com/libp2p/go-libp2p/p2p/protocol/ping"
	ma "github.com/multiformats/go-multiaddr"
)

type pingStreamRecord struct {
	connID  string
	limited bool
}

type connectSpyHost struct {
	libp2phost.Host
	mu           sync.Mutex
	allowLimited []bool
	pingStreams  []pingStreamRecord
}

func (h *connectSpyHost) Connect(ctx context.Context, pi libp2ppeer.AddrInfo) error {
	allowLimited, _ := network.GetAllowLimitedConn(ctx)
	h.mu.Lock()
	h.allowLimited = append(h.allowLimited, allowLimited)
	h.mu.Unlock()
	return h.Host.Connect(ctx, pi)
}

func (h *connectSpyHost) NewStream(ctx context.Context, id libp2ppeer.ID, pids ...protocol.ID) (network.Stream, error) {
	s, err := h.Host.NewStream(ctx, id, pids...)
	if err != nil {
		return nil, err
	}
	for _, pid := range pids {
		if pid == libp2pping.ID {
			stat := s.Conn().Stat()
			h.mu.Lock()
			h.pingStreams = append(h.pingStreams, pingStreamRecord{
				connID:  s.Conn().ID(),
				limited: stat.Limited,
			})
			h.mu.Unlock()
			break
		}
	}
	return s, nil
}

// TestRelayTrackerPublishesCircuitAddr verifies the relay tracker feature
// end-to-end:
//
//  1. Center has relay service enabled and advertises relay_peernames=["center"]
//     via its config supplement so clients know to use it as a relay.
//  2. Node1 starts with relay_peernames=["center"] in its local config.
//     The relay tracker goroutine immediately resolves "center", makes a
//     circuit-v2 reservation, and then advertises the resulting circuit relay
//     multiaddr via member-sync registry announce.
//  3. We poll center's registry until node1's record includes a p2p-circuit
//     address, confirming the tracker published the relay addr.
//  4. Node2 resolves node1 via center and verifies the resolved address list
//     contains a circuit relay addr.
//  5. Node2 opens a tunnel connection to node1 using the resolved addresses
//     (which include the relay addr) and echoes data to confirm e2e data flow.
func TestRelayTrackerPublishesCircuitAddr(t *testing.T) {
	root := projectRoot(t)
	echoAddr := startEchoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// ── Center: relay service enabled; pushes relay_peernames=["center"] ────
	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("center.crt"),
			NodeKeyFile:  e2eCertPath("center.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
			// Center advertises itself as a relay so clients learn to use it.
			RelayPeerNames: []string{"center"},
			RelayService:   config.RelayServiceConfig{Enabled: true},
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()
	center.mustStart(t, ctx)
	center.mustStartRelay(t)

	// Build the canonical boot_addr for downstream nodes.
	centerBootAddrs := addrInfoToStrings(center.libp2pHost)

	// ── Node1: relay_peernames=["center"] → tracker will reserve + publish ──
	node1Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:      centerBootAddrs,
			CAFiles:        []string{e2eCertPath("ca.crt")},
			NodeCertFile:   e2eCertPath("node1.crt"),
			NodeKeyFile:    e2eCertPath("node1.key"),
			ListenAddrs:    []string{"/ip4/127.0.0.1/tcp/0"},
			RelayPeerNames: []string{"center"},
		},
		Resources: []config.ResourceConfig{
			{Name: "echo", Type: "tcp", Target: echoAddr},
		},
	}
	node1 := buildNodeHandle(t, node1Cfg, root)
	defer node1.close()
	node1.mustStart(t, ctx)
	node1.mustStartTunnel(t)

	// ── Step 3: poll center's registry until node1 publishes a relay addr ───
	t.Log("waiting for relay tracker to publish circuit addr ...")
	var node1Record registryRecord
	pollDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(pollDeadline) {
		rec, ok := center.runtime.registry.get("node1")
		if ok {
			for _, addr := range rec.Addrs {
				if strings.Contains(addr, "p2p-circuit") {
					node1Record = rec
					break
				}
			}
		}
		if node1Record.PeerID != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if node1Record.PeerID == "" {
		t.Fatal("relay tracker did not publish a circuit relay addr within timeout")
	}
	hasCircuit := false
	for _, addr := range node1Record.Addrs {
		if strings.Contains(addr, "p2p-circuit") {
			hasCircuit = true
			t.Logf("relay addr published in registry: %s", addr)
		}
	}
	if !hasCircuit {
		t.Fatalf("node1 registry addrs have no circuit relay addr: %v", node1Record.Addrs)
	}

	// ── Step 4: node2 resolves node1 and gets relay addr ────────────────────
	node2Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:    centerBootAddrs,
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("node2.crt"),
			NodeKeyFile:  e2eCertPath("node2.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
		},
	}
	node2 := buildNodeHandle(t, node2Cfg, root)
	defer node2.close()
	node2.mustStart(t, ctx)

	resolveCtx, resolveCancel := context.WithTimeout(ctx, 5*time.Second)
	defer resolveCancel()
	resolved, err := node2.runtime.resolvePeer(resolveCtx, "node1")
	if err != nil {
		t.Fatalf("node2 resolve node1: %v", err)
	}
	hasRelayInResolved := false
	for _, addr := range resolved.Addrs {
		if strings.Contains(addr, "p2p-circuit") {
			hasRelayInResolved = true
			t.Logf("relay addr in resolve result: %s", addr)
		}
	}
	if !hasRelayInResolved {
		t.Fatalf("resolved addrs for node1 contain no circuit relay addr: %v", resolved.Addrs)
	}
	t.Log("relay addr confirmed in resolve result")

	// ── Step 5: node2 opens a tunnel to node1 (using resolved addrs) ────────
	// Build AddrInfo from resolved data; it includes both the direct TCP addr
	// and the circuit relay addr.  tunnel.Dial uses WithAllowLimitedConn so it
	// can use the relay path.
	node1PeerID, err := libp2ppeer.Decode(resolved.PeerID)
	if err != nil {
		t.Fatalf("decode node1 peerid: %v", err)
	}
	node1AddrInfo, err := decodeAddrInfo(node1PeerID, resolved.Addrs)
	if err != nil {
		t.Fatalf("decode node1 addrs: %v", err)
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	defer dialCancel()
	conn, err := tunnel.Dial(dialCtx, node2.runtime.host, *node1AddrInfo, "node1", "echo")
	if err != nil {
		t.Fatalf("tunnel.Dial to node1: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello-tracker")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("tunnel write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("tunnel read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: want %q got %q", msg, buf)
	}
	t.Logf("relay tracker tunnel echo OK: %q", buf)
}

func TestRelayTrackerVouchedAddrsNoDuplicateP2P(t *testing.T) {
	root := projectRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const extAddr = "/dns4/relay.example.com/udp/59188/quic-v1"
	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:        []string{e2eCertPath("ca.crt")},
			NodeCertFile:   e2eCertPath("center.crt"),
			NodeKeyFile:    e2eCertPath("center.key"),
			ListenAddrs:    []string{"/ip4/127.0.0.1/tcp/0"},
			ExternalAddrs:  []string{extAddr},
			RelayPeerNames: []string{"center"},
			RelayService:   config.RelayServiceConfig{Enabled: true},
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()
	center.mustStart(t, ctx)
	center.mustStartRelay(t)

	centerID := center.libp2pHost.ID()
	var centerBootAddrs []string
	for _, full := range addrInfoToStrings(center.libp2pHost) {
		if strings.Contains(full, extAddr) {
			continue
		}
		centerBootAddrs = append(centerBootAddrs, full)
	}
	if len(centerBootAddrs) == 0 {
		t.Fatal("center has no local boot addr")
	}

	node1Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:      centerBootAddrs,
			CAFiles:        []string{e2eCertPath("ca.crt")},
			NodeCertFile:   e2eCertPath("node1.crt"),
			NodeKeyFile:    e2eCertPath("node1.key"),
			ListenAddrs:    []string{"/ip4/127.0.0.1/tcp/0"},
			RelayPeerNames: []string{"center"},
		},
	}
	node1 := buildNodeHandle(t, node1Cfg, root)
	defer node1.close()
	node1.mustStart(t, ctx)

	var node1Record registryRecord
	pollDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(pollDeadline) {
		rec, ok := center.runtime.registry.get("node1")
		if ok {
			for _, addr := range rec.Addrs {
				if strings.Contains(addr, extAddr+"/") && strings.Contains(addr, "p2p-circuit") {
					node1Record = rec
					break
				}
			}
		}
		if node1Record.PeerID != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if node1Record.PeerID == "" {
		t.Fatalf("relay tracker did not publish vouched circuit addr for %s within timeout", extAddr)
	}

	node1ID := node1.libp2pHost.ID()
	wantExact := fmt.Sprintf("%s/p2p/%s/p2p-circuit/p2p/%s", extAddr, centerID, node1ID)
	dupSegment := fmt.Sprintf("/p2p/%s/p2p/%s", centerID, centerID)
	foundExact := false
	for _, addr := range node1Record.Addrs {
		if strings.Contains(addr, dupSegment) {
			t.Fatalf("registry addr contains duplicate relay /p2p segment: %s", addr)
		}
		if addr == wantExact {
			foundExact = true
		}
	}
	if !foundExact {
		t.Fatalf("missing expected vouched circuit addr %s in %v", wantExact, node1Record.Addrs)
	}

	info, err := decodeAddrInfo(node1ID, []string{wantExact})
	if err != nil {
		t.Fatalf("decodeAddrInfo(%s): %v", wantExact, err)
	}
	if len(info.Addrs) != 1 {
		t.Fatalf("decoded addrs = %v, want 1", info.Addrs)
	}
	relayPart, destPart := ma.SplitFunc(info.Addrs[0], func(c ma.Component) bool {
		return c.Protocol().Code == ma.P_CIRCUIT
	})
	if destPart == nil {
		t.Fatalf("decoded addr %s missing /p2p-circuit", info.Addrs[0])
	}
	rinfo, err := libp2ppeer.AddrInfoFromP2pAddr(relayPart)
	if err != nil {
		t.Fatalf("AddrInfoFromP2pAddr(%s): %v", relayPart, err)
	}
	if rinfo.ID != centerID {
		t.Fatalf("relay ID = %s, want %s", rinfo.ID, centerID)
	}
	if len(rinfo.Addrs) != 1 || rinfo.Addrs[0].String() != extAddr {
		t.Fatalf("relay transport addrs = %v, want [%s]", rinfo.Addrs, extAddr)
	}
}

func TestRelayPingOverCircuit(t *testing.T) {
	root := projectRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("center.crt"),
			NodeKeyFile:  e2eCertPath("center.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
			RelayService: config.RelayServiceConfig{Enabled: true},
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()
	center.mustStart(t, ctx)
	center.mustStartRelay(t)

	node1Cfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("node1.crt"),
			NodeKeyFile:  e2eCertPath("node1.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
		},
	}
	node1 := buildNodeHandle(t, node1Cfg, root)
	defer node1.close()
	node1.mustStart(t, ctx)

	centerID := center.libp2pHost.ID()
	centerAddrs := center.libp2pHost.Addrs()
	if len(centerAddrs) == 0 {
		t.Fatal("center host has no listen address")
	}
	centerMA := centerAddrs[0]

	reserveCtx, reserveCancel := context.WithTimeout(ctx, 10*time.Second)
	defer reserveCancel()
	if _, err := circuitv2client.Reserve(reserveCtx, node1.runtime.host, libp2ppeer.AddrInfo{
		ID:    centerID,
		Addrs: []ma.Multiaddr{centerMA},
	}); err != nil {
		t.Fatalf("relay reservation failed: %v", err)
	}

	node2Cfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("node2.crt"),
			NodeKeyFile:  e2eCertPath("node2.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
		},
	}
	node2 := buildNodeHandle(t, node2Cfg, root)
	defer node2.close()
	spy := &connectSpyHost{Host: node2.runtime.host}
	node2.runtime.host = spy
	node2.mustStart(t, ctx)

	node2.runtime.host.Peerstore().AddAddrs(centerID, []ma.Multiaddr{centerMA}, 10*time.Minute)
	node1ID := node1.libp2pHost.ID()
	circuitAddr := fmt.Sprintf("%s/p2p/%s/p2p-circuit/p2p/%s", centerMA, centerID, node1ID)
	node2.runtime.registry.upsert(registryRecord{
		PeerName: "node1",
		PeerID:   node1ID.String(),
		Addrs:    []string{circuitAddr},
	})

	var limitedConnID string
	var firstPingConnID string
	for attempt := 1; attempt <= 2; attempt++ {
		spy.mu.Lock()
		beforeCalls := len(spy.allowLimited)
		beforePingStreams := len(spy.pingStreams)
		spy.mu.Unlock()

		pingCtx, pingCancel := context.WithTimeout(ctx, 10*time.Second)
		rtt, err := node2.runtime.pingPeer(pingCtx, "node1")
		pingCancel()
		if err != nil {
			t.Fatalf("pingPeer attempt %d over circuit failed: %v", attempt, err)
		}
		if rtt < 0 {
			t.Fatalf("pingPeer attempt %d returned negative rtt: %s", attempt, rtt)
		}

		spy.mu.Lock()
		gotCalls := len(spy.allowLimited)
		gotPingStreams := len(spy.pingStreams)
		lastAllow := false
		if gotCalls > 0 {
			lastAllow = spy.allowLimited[gotCalls-1]
		}
		var pingRec pingStreamRecord
		if gotPingStreams > beforePingStreams {
			pingRec = spy.pingStreams[gotPingStreams-1]
		}
		spy.mu.Unlock()

		if gotCalls != beforeCalls+1 {
			t.Fatalf("attempt %d: Connect call count = %d, want %d", attempt, gotCalls, beforeCalls+1)
		}
		if !lastAllow {
			t.Fatalf("attempt %d: Connect did not receive allowLimited=true", attempt)
		}
		if gotPingStreams != beforePingStreams+1 {
			t.Fatalf("attempt %d: ping stream count = %d, want %d", attempt, gotPingStreams, beforePingStreams+1)
		}
		if !pingRec.limited {
			t.Fatalf("attempt %d: ping stream was not opened on a limited connection", attempt)
		}

		conns := node2.libp2pHost.Network().ConnsToPeer(node1ID)
		var foundLimited bool
		for _, c := range conns {
			if c.Stat().Limited {
				foundLimited = true
				if attempt == 1 {
					limitedConnID = c.ID()
					firstPingConnID = pingRec.connID
				} else if c.ID() != limitedConnID {
					t.Fatalf("attempt %d: limited connection ID changed %s -> %s", attempt, limitedConnID, c.ID())
				}
			}
		}
		if !foundLimited {
			t.Fatalf("attempt %d: no limited connection to node1", attempt)
		}
		if attempt == 1 {
			if firstPingConnID == "" || firstPingConnID != limitedConnID {
				t.Fatalf("attempt 1: ping stream conn %q != limited conn %q", firstPingConnID, limitedConnID)
			}
		} else if pingRec.connID != firstPingConnID {
			t.Fatalf("attempt 2: ping reused conn %q, want %q", pingRec.connID, firstPingConnID)
		}
		t.Logf("pingPeer attempt %d over circuit OK: rtt=%s", attempt, rtt)
	}
}
