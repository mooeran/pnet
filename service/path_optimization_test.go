package service

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"testing"
	"time"

	"pnet/config"
	"pnet/webui"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

func TestPathQualityUsesBothWindowsAndTail(t *testing.T) {
	ms := time.Millisecond
	baseline := pathSamples{{80 * ms, 75 * ms, 100 * ms}, {79 * ms, 80 * ms, 85 * ms}}
	for _, tc := range []struct {
		name    string
		samples pathSamples
		ok      bool
	}{
		{"absolute and relative gain", pathSamples{{64 * ms, 50 * ms, 110 * ms}, {64 * ms, 60 * ms, 95 * ms}}, true},
		{"only one fast window", pathSamples{{60 * ms, 50 * ms, 70 * ms}, {65 * ms, 60 * ms, 75 * ms}}, false},
		{"poor tail", pathSamples{{55 * ms, 50 * ms, 111 * ms}, {54 * ms, 60 * ms, 70 * ms}}, false},
		{"sample shortage", pathSamples{{55 * ms, 50 * ms, 0}, {50 * ms, 60 * ms, 70 * ms}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := qualifiesPath(baseline, tc.samples); got != tc.ok {
				t.Fatalf("qualifiesPath = %v", got)
			}
		})
	}
	slow := pathSamples{{20 * ms, 20 * ms, 20 * ms}, {20 * ms, 20 * ms, 20 * ms}}
	fast := pathSamples{{16 * ms, 16 * ms, 16 * ms}, {16 * ms, 16 * ms, 16 * ms}}
	if qualifiesPath(slow, fast) {
		t.Fatal("relative gain alone must not qualify")
	}
}

func TestPathAddressScope(t *testing.T) {
	for _, tc := range []struct {
		ip      string
		private bool
		public  bool
	}{
		{"1.1.1.1", true, true}, {"2606:4700::1", true, true},
		{"10.1.2.3", true, false}, {"fd00::1", true, false},
		{"0.0.0.0", false, false}, {"127.0.0.1", false, false}, {"::1", false, false},
		{"224.0.0.1", false, false}, {"169.254.1.2", false, false}, {"100.64.0.1", false, false},
		{"192.0.2.1", false, false}, {"198.18.0.1", false, false}, {"240.0.0.1", false, false},
		{"2001:db8::1", false, false}, {"fe80::1", false, false}, {"64:ff9b::1", false, false},
	} {
		ip := netip.MustParseAddr(tc.ip)
		if allowedPathIP(ip, false) != tc.public || allowedPathIP(ip, true) != tc.private {
			t.Errorf("%s: wrong public/private classification", ip)
		}
	}
}

func TestPathCandidateQualification(t *testing.T) {
	gm, runtime, priv, cert, idString, xpub := setupSignedRegistryTestPeer(t, "candidate")
	host, err := libp2p.New(libp2p.NoTransports, libp2p.NoListenAddrs)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	id, err := peer.Decode(idString)
	if err != nil {
		t.Fatal(err)
	}
	runtime.host, runtime.memberSyncMgr = host, gm
	runtime.cfg = &config.Config{}
	runtime.mergedCfg = runtime.cfg
	m := newPathManager(runtime)
	now := time.Now().Truncate(time.Second)
	addr := ma.StringCast("/ip4/1.2.3.4/udp/8173/quic-v1")
	other := ma.StringCast("/ip4/1.2.3.4/udp/8174/quic-v1")
	suffix := "/p2p/" + idString

	writeRecord := func(ts time.Time, addresses []string, invalid bool, recordID string) {
		t.Helper()
		signed := signedRegistryRecordForTest(t, priv, cert, "candidate", recordID, xpub, ts.Unix())
		signed.Record.Addrs = addresses
		signed.Signature = signRegistryFixture(t, priv, signed.Record)
		if invalid {
			signed.Signature[0] ^= 1
		}
		gm.regCache["candidate"] = signed
		runtime.registry.upsert(registryRecord{PeerName: "candidate", PeerID: recordID, Addrs: addresses})
	}
	read := func() pathCandidates {
		t.Helper()
		var result pathCandidates
		if err := m.withCandidates(id, "candidate", now, func(values pathCandidates) error {
			result = values
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return result
	}
	// These public-format values are only filtered as strings. No test dials them.
	host.Peerstore().AddAddr(id, addr, time.Hour)
	if len(read().values) != 0 {
		t.Fatal("peerstore candidate escaped qualification")
	}
	writeRecord(now, []string{
		addr.String() + suffix, other.String() + "/p2p/" + host.ID().String(),
		"/dns4/example.invalid/udp/8173/quic-v1" + suffix,
		"/ip4/10.0.0.8/udp/8173/quic-v1" + suffix,
	}, false, idString)
	initial := read()
	if len(initial.values) != 1 || initial.values[0].source != "registry" || initial.values[0].socket.String() != "1.2.3.4:8173" {
		t.Fatalf("signed candidates %+v", initial)
	}
	writeRecord(now.Add(time.Second), []string{addr.String() + suffix}, false, idString)
	if got := read(); got.key != initial.key {
		t.Fatal("refresh changed the effective candidate set")
	}
	writeRecord(now.Add(-registryRecordTTL-time.Second), []string{addr.String() + suffix}, false, idString)
	if len(read().values) != 0 {
		t.Fatal("stale signed record qualified")
	}
	writeRecord(now.Add(registryAnnouncementMaxSkew+time.Second), []string{addr.String() + suffix}, false, idString)
	if len(read().values) != 0 {
		t.Fatal("future signed record qualified")
	}
	writeRecord(now, []string{addr.String() + suffix}, true, idString)
	if len(read().values) != 0 {
		t.Fatal("invalid signed record qualified")
	}
	runtime.cfg.P2P.BootAddrs = []string{other.String() + suffix}
	if got := read(); len(got.values) != 1 || got.values[0].source != "boot" {
		t.Fatalf("boot-only candidate %+v", got)
	}
	m.settings.Peers = map[string]config.PathPeerPolicy{idString: {AllowAddrs: []string{addr.String()}}}
	if len(read().values) != 0 {
		t.Fatal("exact permission added a target or widened the source")
	}
	writeRecord(now, []string{addr.String() + suffix}, false, idString)
	if got := read(); len(got.values) != 1 || !got.values[0].addr.Equal(addr) {
		t.Fatalf("permission intersection %+v", got)
	}
	m.routeSafe = func(config.VpnConfig, netip.Addr) bool { return false }
	if got := read(); len(got.values) != 0 || got.emptyReason() != "unsafe_route" {
		t.Fatalf("unsafe route %+v", got)
	}
	runtime.registry.upsert(registryRecord{PeerName: "candidate", PeerID: host.ID().String()})
	if err := m.withCandidates(id, "candidate", now, func(pathCandidates) error {
		t.Fatal("name reassignment allowed a path")
		return nil
	}); err != pathFailure("stale") {
		t.Fatal(err)
	}
}

// signRegistryFixture creates a local test fixture using a test-generated key.
func signRegistryFixture(t *testing.T, key ed25519.PrivateKey, record RegistryRecord) []byte {
	t.Helper()
	body, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Sign(key, body)
}

func TestPathRetryAndHistoryLimits(t *testing.T) {
	if pathRetryDelay(1, 0) != 48*time.Second ||
		math.Abs(pathRetryDelay(2, 1).Seconds()-144) > .000001 ||
		pathRetryDelay(8, 1) != 30*time.Minute {
		t.Fatal("unexpected bounded retry delays")
	}
	now := time.Now()
	m := &pathManager{now: func() time.Time { return now }, metrics: optimizationMetrics()}
	p := &pathPeer{id: peer.ID("local-fixture"), lastStart: now}
	if m.peerNextLocked(p).Sub(now) != time.Minute {
		t.Fatal("same-peer minimum interval was lost")
	}
	// Changing candidates must neither unblock a certificate denial nor clear backoff.
	p.blocked = "identity_failed"
	p.next = now.Add(10 * time.Minute)
	m.updateCandidatesLocked(p, pathCandidates{key: hashStrings([]string{"fixture"})}, now)
	if p.blocked == "" || m.peerNextLocked(p) != p.next {
		t.Fatal("address change cleared authorization or peer cooldown")
	}
	for i := range 23 {
		m.recordLocked(&pathJob{peer: p, task: webui.PathTask{ID: fmt.Sprint(i),
			StartedAt: now, FinishedAt: now, Action: "probe", Source: "manual", Status: "verified"}})
	}
	if len(m.history) != 20 || m.history[0].task.ID != "3" {
		t.Fatalf("history retention len=%d, first=%s", len(m.history), m.history[0].task.ID)
	}
	m.pruneHistoryLocked(now.Add(pathHistoryTTL))
	if len(m.history) != 0 {
		t.Fatal("expired task retained")
	}
}

func TestPathNoResourceFallbackClassification(t *testing.T) {
	for _, err := range []error{network.ErrResourceLimitExceeded,
		&network.StreamError{ErrorCode: network.StreamRateLimited},
		&network.ConnError{ErrorCode: network.ConnResourceLimitExceeded}} {
		if reason := pathReason(err, "path_error"); reason != "resource_limit" {
			t.Errorf("resource denial could trigger a fallback: %v => %s", err, reason)
		}
	}
	if reason := pathReason(context.Canceled, "path_error"); reason != "cancelled" {
		t.Fatal(reason)
	}
}

func TestParseBootAddrsGroupsByTargetAndPreservesDistinctPaths(t *testing.T) {
	makeID := func() peer.ID {
		t.Helper()
		_, pub, err := crypto.GenerateEd25519Key(nil)
		if err != nil {
			t.Fatal(err)
		}
		id, err := peer.IDFromPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b, relay, empty := makeID(), makeID(), makeID(), makeID()
	addr := func(path string, id peer.ID) string { return path + "/p2p/" + id.String() }
	wss := "/dns4/example.invalid/tcp/8443/tls/sni/one.example.invalid/ws/http-path/first"
	wssPath := "/dns4/example.invalid/tcp/8443/tls/sni/one.example.invalid/ws/http-path/second"
	wssSNI := "/dns4/example.invalid/tcp/8443/tls/sni/two.example.invalid/ws/http-path/first"
	relayAddr := addr("/ip4/192.0.2.8/tcp/9001", relay) + "/p2p-circuit"
	quicAddr := "/ip6/2001:db8::8/udp/9001/quic-v1"
	inputs := []string{"  " + addr(wss, a) + " ", addr("/ip4/192.0.2.8/tcp/9001", b),
		addr(wssPath, a), addr(quicAddr, a), addr(wssSNI, a), addr(wss, a), addr(relayAddr, a), addr("", empty)}
	groups, err := parseBootAddrs(inputs)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 3 || groups[0].ID != a || groups[1].ID != b || groups[2].ID != empty || len(groups[2].Addrs) != 0 {
		t.Fatalf("invalid stable group order %+v", groups)
	}
	want := []string{wss, wssPath, quicAddr, wssSNI, relayAddr}
	if len(groups[0].Addrs) != len(want) {
		t.Fatalf("invalid address list %+v", groups[0].Addrs)
	}
	for i, raw := range want {
		if groups[0].Addrs[i].String() != raw {
			t.Fatalf("address %d = %s, want %s", i, groups[0].Addrs[i], raw)
		}
	}
	if _, err := parseBootAddrs(append(inputs, "/ip4/192.0.2.8/tcp/9001")); err == nil {
		t.Fatal("targetless boot address accepted")
	}
}
