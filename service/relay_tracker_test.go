package service

import (
	"context"
	"crypto/rand"
	"fmt"
	"testing"

	"pnet/config"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

func mustTestPeerID(t *testing.T) libp2ppeer.ID {
	t.Helper()
	_, pub, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	id, err := libp2ppeer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatalf("derive peer id: %v", err)
	}
	return id
}

func TestBuildRelayCircuitAddrs(t *testing.T) {
	relayID := mustTestPeerID(t)
	otherID := mustTestPeerID(t)

	quicBase := "/dns4/relay.example.com/udp/59188/quic-v1"
	wssBase := "/dns4/relay.example.com/tcp/443/wss"
	tcpBase := "/ip4/198.51.100.10/tcp/4101"

	tests := []struct {
		name  string
		addrs []ma.Multiaddr
		want  []string
	}{
		{
			name: "vouched addrs already carrying relay peer id",
			addrs: []ma.Multiaddr{
				ma.StringCast(fmt.Sprintf("%s/p2p/%s", quicBase, relayID)),
				ma.StringCast(fmt.Sprintf("%s/p2p/%s", wssBase, relayID)),
			},
			want: []string{
				fmt.Sprintf("%s/p2p/%s/p2p-circuit", quicBase, relayID),
				fmt.Sprintf("%s/p2p/%s/p2p-circuit", wssBase, relayID),
			},
		},
		{
			name: "fallback transport addrs without relay peer id",
			addrs: []ma.Multiaddr{
				ma.StringCast(tcpBase),
			},
			want: []string{
				fmt.Sprintf("%s/p2p/%s/p2p-circuit", tcpBase, relayID),
			},
		},
		{
			name: "already doubled relay peer id normalized",
			addrs: []ma.Multiaddr{
				ma.StringCast(fmt.Sprintf("%s/p2p/%s/p2p/%s", quicBase, relayID, relayID)),
			},
			want: []string{
				fmt.Sprintf("%s/p2p/%s/p2p-circuit", quicBase, relayID),
			},
		},
		{
			name: "skip mismatched bare nil and nested circuit addrs",
			addrs: []ma.Multiaddr{
				nil,
				ma.StringCast(fmt.Sprintf("%s/p2p/%s", quicBase, otherID)),
				ma.StringCast(fmt.Sprintf("/p2p/%s", relayID)),
				ma.StringCast(fmt.Sprintf("%s/p2p/%s/p2p-circuit", wssBase, relayID)),
				ma.StringCast(fmt.Sprintf("%s/p2p/%s/p2p-circuit/p2p/%s", quicBase, relayID, otherID)),
				ma.StringCast(tcpBase),
			},
			want: []string{
				fmt.Sprintf("%s/p2p/%s/p2p-circuit", tcpBase, relayID),
			},
		},
		{
			name: "deduplicate with and without trailing relay peer id",
			addrs: []ma.Multiaddr{
				ma.StringCast(quicBase),
				ma.StringCast(fmt.Sprintf("%s/p2p/%s", quicBase, relayID)),
				ma.StringCast(fmt.Sprintf("%s/p2p/%s", wssBase, relayID)),
				ma.StringCast(wssBase),
			},
			want: []string{
				fmt.Sprintf("%s/p2p/%s/p2p-circuit", quicBase, relayID),
				fmt.Sprintf("%s/p2p/%s/p2p-circuit", wssBase, relayID),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildRelayCircuitAddrs(relayID, tc.addrs)
			if err != nil {
				t.Fatalf("buildRelayCircuitAddrs: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %d addrs (%v), want %d (%v)", len(got), got, len(tc.want), tc.want)
			}
			for i, addr := range got {
				if addr.String() != tc.want[i] {
					t.Errorf("addr[%d] = %s, want %s", i, addr, tc.want[i])
				}
				relayPart, destPart := ma.SplitFunc(addr, func(c ma.Component) bool {
					return c.Protocol().Code == ma.P_CIRCUIT
				})
				if destPart == nil {
					t.Fatalf("addr[%d] %s missing /p2p-circuit", i, addr)
				}
				rinfo, err := libp2ppeer.AddrInfoFromP2pAddr(relayPart)
				if err != nil {
					t.Fatalf("AddrInfoFromP2pAddr(%s): %v", relayPart, err)
				}
				if rinfo.ID != relayID {
					t.Errorf("relay ID = %s, want %s", rinfo.ID, relayID)
				}
				if len(rinfo.Addrs) != 1 {
					t.Fatalf("relay Addrs = %v, want 1 addr", rinfo.Addrs)
				}
				if _, err := rinfo.Addrs[0].ValueForProtocol(ma.P_P2P); err == nil {
					t.Errorf("relay transport addr %s unexpectedly still contains /p2p", rinfo.Addrs[0])
				}
			}
		})
	}

	if _, err := buildRelayCircuitAddrs("", []ma.Multiaddr{ma.StringCast(tcpBase)}); err == nil {
		t.Fatal("expected error for empty relayID")
	}
}

func TestRefreshRelayReservationsClearsWhenEmpty(t *testing.T) {
	relayID := mustTestPeerID(t)
	r := &nodeRuntime{
		mergedCfg: &config.Config{},
		relayAddrs: []ma.Multiaddr{
			ma.StringCast(fmt.Sprintf("/dns4/relay.example.com/udp/59188/quic-v1/p2p/%s/p2p-circuit", relayID)),
		},
		bootRefreshCh: make(chan bootRefreshReason, 4),
	}

	r.refreshRelayReservations(context.Background())

	r.relayMu.RLock()
	remaining := len(r.relayAddrs)
	r.relayMu.RUnlock()
	if remaining != 0 {
		t.Fatalf("expected relayAddrs cleared, got %d", remaining)
	}

	select {
	case reason := <-r.bootRefreshCh:
		if reason != bootRefreshAnnounceNow {
			t.Fatalf("bootRefreshCh reason = %v, want bootRefreshAnnounceNow", reason)
		}
	default:
		t.Fatal("expected bootRefreshAnnounceNow after clearing relayAddrs")
	}

	// Second call when already empty must not emit another announce signal.
	r.refreshRelayReservations(context.Background())
	select {
	case reason := <-r.bootRefreshCh:
		t.Fatalf("unexpected bootRefreshCh signal when relayAddrs unchanged: %v", reason)
	default:
	}
}
