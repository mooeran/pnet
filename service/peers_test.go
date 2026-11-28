package service

import (
	"strings"
	"testing"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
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
		LocalVersion:  "v1.2.2",
		Connected: []peerConnSnapshot{{
			PeerID:   "12D3KooRemote",
			PeerName: "remote",
			Version:  "v1.2.1.498855+99e241b",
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
		"local peername=local peerid=12D3KooLocal version=v1.2.2",
		"connected=1",
		"remote peerid=12D3KooRemote groups=test version=v1.2.1.498855+99e241b",
		"Outbound /ip4/192.0.2.1/tcp/4001 transport=quic-v1",
		"registry=1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

func TestPeerAppVersion(t *testing.T) {
	h, err := libp2p.New(libp2p.NoListenAddrs)
	if err != nil {
		t.Fatalf("libp2p.New: %v", err)
	}
	defer h.Close()

	pid := h.ID()
	if got := peerAppVersion(nil, pid); got != "" {
		t.Fatalf("nil host: got %q, want empty", got)
	}
	if got := peerAppVersion(h, ""); got != "" {
		t.Fatalf("empty peerID: got %q, want empty", got)
	}
	if got := peerAppVersion(h, libp2ppeer.ID("missing")); got != "" {
		t.Fatalf("missing entry: got %q, want empty", got)
	}

	cases := []struct {
		name string
		raw  any
		want string
	}{
		{"semver", "pnet/v1.2.1", "v1.2.1"},
		{"full_build_ver", "pnet/v1.2.1.498855+99e241b", "v1.2.1.498855+99e241b"},
		{"trimmed_whitespace", "pnet/  v1.2.2  ", "v1.2.2"},
		{"legacy_default_agent", "github.com/libp2p/go-libp2p", ""},
		{"empty_suffix", "pnet/   ", ""},
		{"control_char", "pnet/v1.2.1\nbad", ""},
		{"del_char", "pnet/v1.2.1\x7f", ""},
		{"non_ascii", "pnet/v1.2.1-版本", ""},
		{"too_long", "pnet/" + strings.Repeat("a", maxPeerAppVersion+1), ""},
		{"max_length_ok", "pnet/" + strings.Repeat("a", maxPeerAppVersion), strings.Repeat("a", maxPeerAppVersion)},
		{"non_string", 12345, ""},
	}
	for _, tc := range cases {
		if err := h.Peerstore().Put(pid, "AgentVersion", tc.raw); err != nil {
			t.Fatalf("%s Put: %v", tc.name, err)
		}
		if got := peerAppVersion(h, pid); got != tc.want {
			t.Fatalf("%s: got %q, want %q", tc.name, got, tc.want)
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
