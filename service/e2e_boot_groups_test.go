//go:build e2e

package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"pnet/config"
	"pnet/pki"
	"pnet/webui"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

func TestGroupedBootFallbackAndAlreadyConnectedAddresses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := t.TempDir()
	ca, key := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	otherCA, otherKey := filepath.Join(dir, "other-ca.crt"), filepath.Join(dir, "other-ca.key")
	for _, issuer := range [][2]string{{ca, key}, {otherCA, otherKey}} {
		if _, err := pki.GenerateCA(issuer[0], issuer[1], "boot-fixture", nil, 1, -1); err != nil {
			t.Fatal(err)
		}
	}
	start := func(name, ca, key string, addrs []string) *nodeHandle {
		t.Helper()
		crt, nodeKey := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		if _, err := pki.IssueNodeCert(nodeKey, crt, name, []string{"fixture"}, ca, key, 1, nil); err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{P2P: config.P2PConfig{CAFiles: []string{ca}, NodeCertFile: crt,
			NodeKeyFile: nodeKey, ListenAddrs: addrs, Obfs: new(bool)}}
		h := buildNodeHandle(t, cfg, dir)
		t.Cleanup(h.close)
		h.mustStart(t, ctx)
		return h
	}
	wsOnly := []string{"/ip4/127.0.0.1/tcp/0/ws"}
	a := start("boot-a", ca, key, wsOnly)
	b := start("boot-b", ca, key, wsOnly)
	unauthorized := start("boot-other", otherCA, otherKey, wsOnly)
	failed := start("boot-unavailable", ca, key, wsOnly)
	proxy := newGatedWebSocketProxy(t, b.libp2pHost.Addrs())
	proxy.unblock()
	bootB := b.libp2pHost.ID()
	toPeer := func(addr ma.Multiaddr, id peer.ID) string { return addr.String() + "/p2p/" + id.String() }
	inactiveUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer inactiveUDP.Close()
	quic := ma.StringCast(fmt.Sprintf("/ip4/127.0.0.1/udp/%d/quic-v1", inactiveUDP.LocalAddr().(*net.UDPAddr).Port))
	dead := addrInfoToStrings(failed.libp2pHost)[0]
	failed.close()
	badIdentity := addrInfoToStrings(unauthorized.libp2pHost)[0]

	a.runtime.cfg.P2P.BootAddrs = []string{toPeer(quic, bootB), dead,
		toPeer(proxy.addr, bootB), toPeer(proxy.addr, bootB)}
	if err := a.runtime.connectBootAddrs(ctx, true); err != nil {
		t.Fatalf("QUIC black hole, WSS fallback and partial peer failures: %v", err)
	}
	conns := a.libp2pHost.Network().ConnsToPeer(bootB)
	if len(conns) != 1 || addressLayer(conns[0].RemoteMultiaddr()) != "wss" {
		t.Fatalf("group did not fall back to WSS: %v", conns)
	}
	second := b.libp2pHost.Addrs()[0]
	a.runtime.cfg.P2P.BootAddrs = []string{toPeer(proxy.addr, bootB), toPeer(second, bootB)}
	if err := a.runtime.connectBootAddrs(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(a.libp2pHost.Network().ConnsToPeer(bootB)) != 1 ||
		!slices.ContainsFunc(a.libp2pHost.Peerstore().Addrs(bootB), func(a ma.Multiaddr) bool { return a.Equal(second) }) {
		t.Fatal("already-connected group failed to add the new candidate without redial")
	}
	rawTCP := strings.TrimSuffix(second.String(), "/ws")
	if rawTCP == second.String() {
		t.Fatalf("expected the loopback WebSocket fixture, observed %s", second)
	}
	a.runtime.cfg.P2P.BootAddrs = append(a.runtime.cfg.P2P.BootAddrs, rawTCP+"/p2p/"+bootB.String())
	conflict := slices.ContainsFunc(a.runtime.localPathInfo(bootB).Candidates, func(candidate webui.PathCandidateEvidence) bool {
		return candidate.Addr == second.String() && candidate.Note == "tcp_same_endpoint"
	})
	if !conflict {
		t.Fatal("same-port TCP and WS candidates lack the diagnostic warning")
	}
	a.runtime.cfg.P2P.BootAddrs = a.runtime.cfg.P2P.BootAddrs[:2]
	if err := a.libp2pHost.Network().ClosePeer(bootB); err != nil {
		t.Fatal(err)
	}
	if err := a.runtime.connectBootAddrs(ctx, true); err != nil {
		t.Fatalf("group did not reconnect: %v", err)
	}

	a.runtime.cfg.P2P.BootAddrs = []string{dead}
	if err := a.runtime.connectBootAddrs(ctx, true); !errors.Is(err, errNoBootAddrConnected) {
		t.Fatalf("all unreachable boot group returned %v", err)
	}
	a.runtime.cfg.P2P.BootAddrs = []string{badIdentity, dead}
	if err := a.runtime.connectBootAddrs(ctx, true); err == nil || errors.Is(err, errNoBootAddrConnected) {
		// A previous native dial backoff may temporarily mask the certificate result.
		a.runtime.clearBootDialBackoff()
		if err := a.runtime.connectBootAddrs(ctx, true); err == nil || errors.Is(err, errNoBootAddrConnected) {
			t.Fatalf("bad identity boot group returned %v", err)
		}
	}
}
