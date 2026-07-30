package service

import (
	"strings"
	"testing"
	"time"
)

func TestCenterRegistryListRecords(t *testing.T) {
	registry := newCenterRegistry()
	registry.upsert(registryRecord{PeerName: "node-b", PeerID: "peer-b"})
	registry.upsert(registryRecord{PeerName: "node-a", PeerID: "peer-a"})
	registry.upsert(registryRecord{
		PeerName:  "node-expired",
		PeerID:    "peer-expired",
		ExpiresAt: time.Now().Add(-time.Second),
	})

	records := registry.listRecords()
	if len(records) != 2 {
		t.Fatalf("listRecords() len=%d, want 2", len(records))
	}
	if records[0].PeerName != "node-a" || records[1].PeerName != "node-b" {
		t.Fatalf("listRecords() order=%v, want [node-a node-b]", []string{records[0].PeerName, records[1].PeerName})
	}
}

func TestWritePeerStatusText(t *testing.T) {
	var buf stringsBuilder
	snapshot := peerStatusSnapshot{
		LocalPeerName: "local",
		LocalPeerID:   "12D3KooLocal",
		Connected: []peerConnSnapshot{{
			PeerID:   "12D3KooRemote",
			PeerName: "remote",
			Groups:   []string{"test"},
			Conns: []connSnapshot{{
				RemoteAddr: "/ip4/192.0.2.1/tcp/4001",
				Direction:  "Outbound",
				Transport:  "quic-v1",
				Security:   "biztls",
				Muxer:      "yamux",
			}},
		}},
		Registry: []registrySnapshot{{
			PeerName: "remote",
			PeerID:   "12D3KooRemote",
			Addrs:    []string{"/ip4/192.0.2.1/tcp/4001"},
		}},
	}
	if err := writePeerStatus(&buf, snapshot, false); err != nil {
		t.Fatalf("writePeerStatus: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"local peername=local peerid=12D3KooLocal",
		"connected=1",
		"remote peerid=12D3KooRemote groups=test",
		"Outbound /ip4/192.0.2.1/tcp/4001 transport=quic-v1",
		"registry=1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

type stringsBuilder struct {
	b []byte
}

func (s *stringsBuilder) Write(p []byte) (int, error) {
	s.b = append(s.b, p...)
	return len(p), nil
}

func (s *stringsBuilder) String() string {
	return string(s.b)
}
