//go:build e2e

package service

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"pnet/config"
	"pnet/tunnel"

	circuitv2client "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"

	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// TestRelayCircuit verifies the circuit relay v2 path:
//   - center runs the relay service
//   - node1 makes a relay reservation with center
//   - node2 connects to node1 via the circuit relay address
//   - the tunnel protocol is usable over the relayed connection
func TestRelayCircuit(t *testing.T) {
	root := projectRoot(t)
	echoAddr := startEchoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// ── Center (relay service enabled) ──────────────────────────────────────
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

	// ── Node1 (will reserve a relay slot; exposes echo resource) ────────────
	node1Cfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("node1.crt"),
			NodeKeyFile:  e2eCertPath("node1.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
		},
		Resources: []config.ResourceConfig{
			{Name: "echo", Type: "tcp", Target: echoAddr},
		},
	}
	node1 := buildNodeHandle(t, node1Cfg, root)
	defer node1.close()
	node1.mustStart(t, ctx)
	node1.mustStartTunnel(t)

	// Get center's peer ID and the port the kernel actually bound.
	centerPeerID := center.libp2pHost.ID()
	centerAddrs := center.libp2pHost.Addrs()
	if len(centerAddrs) == 0 {
		t.Fatal("center host has no listen address")
	}
	centerMA := centerAddrs[0]
	centerAddrInfo := libp2ppeer.AddrInfo{ID: centerPeerID, Addrs: []ma.Multiaddr{centerMA}}

	// Node1 requests a relay reservation from center.
	reserveCtx, reserveCancel := context.WithTimeout(ctx, 10*time.Second)
	defer reserveCancel()
	reservation, err := circuitv2client.Reserve(reserveCtx, node1.runtime.host, centerAddrInfo)
	if err != nil {
		t.Fatalf("relay reservation failed: %v", err)
	}
	t.Logf("relay reservation OK: expiry=%v relay_addrs=%v", reservation.Expiration, reservation.Addrs)

	// ── Node2 (dials node1 via relay) ────────────────────────────────────────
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
	node2.mustStart(t, ctx)

	// Build the circuit relay multiaddr for node1.
	// Format: <center-listen>/p2p/<centerID>/p2p-circuit
	circuitMA, err := ma.NewMultiaddr(
		fmt.Sprintf("%s/p2p/%s/p2p-circuit", centerMA, centerPeerID),
	)
	if err != nil {
		t.Fatalf("build circuit maddr: %v", err)
	}
	node1RelayAddrInfo := libp2ppeer.AddrInfo{
		ID:    node1.runtime.host.ID(),
		Addrs: []ma.Multiaddr{circuitMA},
	}

	// Pre-add center's addr to node2's peerstore so it can route via relay.
	node2.runtime.host.Peerstore().AddAddrs(centerPeerID, []ma.Multiaddr{centerMA}, 10*time.Minute)

	// Connect node2 → node1 via relay.  The relay connection is "limited"
	// (transient) in libp2p terms; we must use WithAllowLimitedConn so that
	// the swarm doesn't wait for a direct connection that will never come.
	relayCtx := libp2pnetwork.WithAllowLimitedConn(ctx, "relay-test")
	connectCtx, connectCancel := context.WithTimeout(relayCtx, 15*time.Second)
	defer connectCancel()
	if err := node2.runtime.host.Connect(connectCtx, node1RelayAddrInfo); err != nil {
		t.Fatalf("connect via relay: %v", err)
	}
	t.Log("relay circuit connection established")

	snapshot := node2.runtime.connectionSnapshot()
	foundRelay := false
	for _, c := range snapshot.Connections {
		if c.PeerID == node1.libp2pHost.ID().String() && c.Direction == "Outbound" &&
			strings.Contains(c.RemoteAddr, "/p2p/"+centerPeerID.String()+"/p2p-circuit") {
			foundRelay = true
			if c.Limited == nil || !*c.Limited || c.RemoteLayer != "relay" || c.DCUtRTrigger != "ineligible" {
				t.Fatalf("outbound relay diagnostics: %+v", c)
			}
		}
	}
	if !foundRelay {
		t.Fatalf("missing outbound path through relay: %+v", snapshot)
	}
	foundInbound := false
	for _, c := range node1.runtime.connectionSnapshot().Connections {
		if c.PeerID == node2.libp2pHost.ID().String() && c.Direction == "Inbound" && c.RemoteLayer == "relay" {
			foundInbound = true
			if c.DCUtRTrigger != "inbound_relay" {
				t.Fatalf("inbound relay eligibility: %+v", c)
			}
		}
	}
	info := node1.runtime.localPathInfo(node2.libp2pHost.ID())
	if !foundInbound || info.DCUtRHistory != "unknown" {
		t.Fatalf("loopback-only relay diagnostics: found=%t history=%s", foundInbound, info.DCUtRHistory)
	}

	// Use the tunnel protocol over the relay connection to verify data flow.
	tunnelConn, err := tunnel.Dial(connectCtx, node2.runtime.host, node1RelayAddrInfo, "node1", "echo")
	if err != nil {
		t.Fatalf("tunnel.Dial over relay: %v", err)
	}
	defer tunnelConn.Close()

	msg := []byte("hello-relay")
	if _, err := tunnelConn.Write(msg); err != nil {
		t.Fatalf("tunnel write: %v", err)
	}
	tunnelConn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(tunnelConn, buf); err != nil {
		t.Fatalf("tunnel read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: want %q got %q", msg, buf)
	}
	t.Logf("relay tunnel echo OK: %q", buf)
}
