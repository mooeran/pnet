//go:build e2e

package service

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"pnet/config"
	"pnet/tunnel"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
)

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
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46901"},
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
			ListenAddrs:    []string{"/ip4/127.0.0.1/tcp/46902"},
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
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46903"},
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
