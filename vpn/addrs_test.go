package vpn

import (
	"net"
	"testing"
)

func TestIPsFromMultiaddrStrings(t *testing.T) {
	ips := IPsFromMultiaddrStrings([]string{
		"/ip4/203.0.113.10/tcp/4101/p2p/12D3KooWTest",
		"/ip6/2001:db8::1/udp/4101/quic-v1",
	})
	if len(ips) != 2 {
		t.Fatalf("want 2 ips, got %d", len(ips))
	}
	if ips[0].String() != "203.0.113.10" {
		t.Fatalf("ip4 %s", ips[0])
	}
}

func TestCollectP2PExcludeIPsDedup(t *testing.T) {
	ips := CollectP2PExcludeIPs(
		[]string{"/ip4/203.0.113.10/tcp/4101/p2p/12D3KooWTest"},
		nil, nil, nil,
		[]string{"/ip4/203.0.113.10/tcp/4102/p2p/12D3KooWOther"},
		nil,
	)
	if len(ips) != 1 {
		t.Fatalf("want 1 deduped ip, got %d", len(ips))
	}
}

func TestParseRoutePrefixesHost(t *testing.T) {
	nets, err := ParseRoutePrefixes([]string{"10.0.0.0/8", "203.0.113.1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(nets) != 2 {
		t.Fatal(len(nets))
	}
	if nets[1].IP.String() != "203.0.113.1" {
		t.Fatal(nets[1])
	}
}

func TestFilterExcludeConflictsSkipsVPNRoutes(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("203.0.113.10"),
		net.ParseIP("10.88.0.1"),
		net.ParseIP("0.0.0.0"),
	}
	got := FilterExcludeConflicts(ips, []string{"10.88.0.0/24"})
	if len(got) != 1 || got[0].String() != "203.0.113.10" {
		t.Fatalf("got %v", got)
	}
}

func TestPacketFromClient(t *testing.T) {
	_, n, _ := net.ParseCIDR("10.88.0.2/32")
	pkt := make([]byte, 20)
	copy(pkt[12:16], n.IP.To4())
	if !packetFromClient(pkt, n) {
		t.Fatal("expected match")
	}
	copy(pkt[12:16], net.IPv4(10, 88, 0, 9).To4())
	if packetFromClient(pkt, n) {
		t.Fatal("expected no match")
	}
}
