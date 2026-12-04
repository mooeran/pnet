package service

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"path/filepath"
	"testing"
	"time"

	"pnet/config"
	"pnet/pki"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
)

type staticVerifiedIdentityProvider map[libp2ppeer.ID]pki.Identity

func (p staticVerifiedIdentityProvider) VerifiedIdentity(remote libp2ppeer.ID) (pki.Identity, bool) {
	identity, ok := p[remote]
	return identity, ok
}

type deletingVerifiedIdentityProvider struct {
	identities map[libp2ppeer.ID]pki.Identity
	deleted    []libp2ppeer.ID
}

func (p *deletingVerifiedIdentityProvider) VerifiedIdentity(remote libp2ppeer.ID) (pki.Identity, bool) {
	identity, ok := p.identities[remote]
	return identity, ok
}

func (p *deletingVerifiedIdentityProvider) DeleteVerifiedIdentity(remote libp2ppeer.ID) {
	p.deleted = append(p.deleted, remote)
	delete(p.identities, remote)
}

type testPeerConnState struct {
	id     string
	closed bool
}

func (c testPeerConnState) ID() string {
	return c.id
}

func (c testPeerConnState) IsClosed() bool {
	return c.closed
}

func TestRegistryTimestampAcceptableRejectsInt64UpperBoundary(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	maxOK := registryMaxAcceptableUnix(now)
	if !registryTimestampAcceptable(maxOK, now) {
		t.Fatalf("timestamp %d at skew limit should be acceptable", maxOK)
	}
	if registryTimestampAcceptable(maxOK+1, now) {
		t.Fatalf("timestamp %d above skew limit should be rejected", maxOK+1)
	}
	if registryTimestampAcceptable(math.MaxInt64, now) {
		t.Fatal("max int64 timestamp must be rejected before time.Unix wrap")
	}
	if !registryCacheTimestampUnusable(math.MaxInt64, now) {
		t.Fatal("max int64 cached timestamp must be unusable")
	}
}

func TestRegistrySeenAtCompensatesSlowPeerClock(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	slowTS := now.Add(-time.Minute).Unix()
	seen := registrySeenAtFromAnnouncement(slowTS, now, false, true)
	if !seen.Equal(now) {
		t.Fatalf("SeenAt = %v, want local now %v", seen, now)
	}
	if !presenceFresh(seen, now) {
		t.Fatal("slow but recent announcement should count as present")
	}
	oldTS := now.Add(-2 * time.Hour).Unix()
	first := registrySeenAtFromAnnouncement(oldTS, now, true, true)
	if !first.Equal(time.Unix(oldTS, 0)) {
		t.Fatalf("first record SeenAt = %v, want signed time", first)
	}
	if presenceFresh(first, now) {
		t.Fatal("two-hour-old first record must not look present")
	}
}

func TestRegistryTimestampCacheAcceptableUses24hBound(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ts2h := now.Add(2 * time.Hour).Unix()
	if !registryTimestampCacheAcceptable(ts2h, now) {
		t.Fatal("2h future should update dial cache")
	}
	if registryTimestampAcceptable(ts2h, now) {
		t.Fatal("2h future must not count as present")
	}
	ts25h := now.Add(25 * time.Hour).Unix()
	if registryTimestampCacheAcceptable(ts25h, now) {
		t.Fatal("timestamp beyond 24h must be rejected for cache")
	}
}

func TestRegistrySeenAtClampsFutureSkewForPresence(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	futureTS := now.Add(registryAnnouncementMaxSkew).Unix()
	seen := registrySeenAtFromAnnouncement(futureTS, now, true, true)
	if !seen.Equal(now) {
		t.Fatalf("SeenAt = %v, want local now %v", seen, now)
	}
	if !presenceFresh(seen, now) {
		t.Fatal("clamped announcement should count as present at acceptance")
	}
	if presenceFresh(seen, now.Add(presenceOnlineTTL+time.Second)) {
		t.Fatal("presence should expire about presenceOnlineTTL after acceptance, not after peer clock")
	}
}

func TestCenterRegistryUpsertAssignsExpiryByDefault(t *testing.T) {
	registry := newCenterRegistry()
	before := time.Now()
	registry.upsert(registryRecord{PeerName: "node-a", PeerID: "peer-a"})
	record, ok := registry.get("node-a")
	if !ok {
		t.Fatal("registry missing node-a")
	}
	if record.ExpiresAt.IsZero() {
		t.Fatal("registry record expiry not assigned")
	}
	if record.ExpiresAt.Before(before.Add(registryRecordTTL - time.Minute)) {
		t.Fatalf("record expiry too early: %v", record.ExpiresAt)
	}
	if !record.SeenAt.IsZero() {
		t.Fatalf("registry upsert should not infer presence; SeenAt=%v", record.SeenAt)
	}
}

func TestCenterRegistryGetDropsExpiredRecord(t *testing.T) {
	registry := newCenterRegistry()
	registry.upsert(registryRecord{PeerName: "node-a", PeerID: "peer-a", ExpiresAt: time.Now().Add(-time.Second)})
	if _, ok := registry.get("node-a"); ok {
		t.Fatal("expired record should not be returned")
	}
	if _, ok := registry.records["node-a"]; ok {
		t.Fatal("expired record should be evicted")
	}
}

func TestRuntimeStartDoesNotBlockProxyStartupWhenInitialBootUnreachable(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "test-ca", []string{"test"}, 1, -1); err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	nodeCert, nodeKey, _ := issueTestNodeCert(t, dir, "node-a", []string{"test"}, caCert, caKey)
	bootPeerID, err := pki.GenerateNodeKey(filepath.Join(dir, "boot.key"))
	if err != nil {
		t.Fatalf("GenerateNodeKey: %v", err)
	}
	_, closedPort, err := net.SplitHostPort(reserveTCPAddr(t))
	if err != nil {
		t.Fatalf("split reserved addr: %v", err)
	}
	echoAddr := newEchoTCPServer(t)
	cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:    []string{fmt.Sprintf("/ip4/127.0.0.1/tcp/%s/p2p/%s", closedPort, bootPeerID)},
			CAFiles:      []string{caCert},
			NodeCertFile: nodeCert,
			NodeKeyFile:  nodeKey,
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
		},
		Ftun: []config.FtunConfig{{Listen: "127.0.0.1:0", Target: echoAddr}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	key, err := pki.Libp2pPrivateKeyFromFile(nodeKey)
	if err != nil {
		t.Fatalf("load node key: %v", err)
	}
	host, verifiedPeers, err := newHost(cfg, key)
	if err != nil {
		t.Fatalf("newHost: %v", err)
	}
	defer host.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime := newNodeRuntime(cfg, host, pki.Identity{PeerName: "node-a", Groups: []string{"test"}}, verifiedPeers)
	// Attach before start, matching service.Run. announceLoop reads proxyMgr
	// as soon as member-sync starts.
	pm := newProxyManager(ctx, runtime, nodeKey)
	runtime.proxyMgr = pm
	defer pm.Close()
	if err := runtime.start(ctx); err != nil {
		t.Fatalf("runtime.start should continue after unreachable boot_addr: %v", err)
	}
	if err := pm.Update(runtime.mergedCfg); err != nil {
		t.Fatalf("proxy manager should start after boot failure: %v", err)
	}
	pm.mu.Lock()
	if pm.ftun == nil || len(pm.ftun.listeners) != 1 {
		pm.mu.Unlock()
		t.Fatal("expected ftun listener to start after unreachable boot_addr")
	}
	listenAddr := pm.ftun.listeners[0].Addr().String()
	pm.mu.Unlock()
	assertFtunEcho(t, listenAddr, "boot-failure-does-not-block-ftun")
}

func TestIsBootAddrUnreachable(t *testing.T) {
	if !isBootAddrUnreachable(errors.New(`dial tcp4 127.0.0.1:1: connect: connection refused`)) {
		t.Fatal("expected connection refused to be unreachable")
	}
	if isBootAddrUnreachable(errors.New("failed to negotiate stream multiplexer: remote error: tls: bad certificate")) {
		t.Fatal("expected TLS handshake failure to not be unreachable")
	}
	if isBootAddrUnreachable(errors.New("connection failed")) {
		t.Fatal("expected member-sync rejection to not be unreachable")
	}
}

func TestHashStringsStableForSortedAddrs(t *testing.T) {
	left := hashStrings([]string{"b", "a"})
	right := hashStrings([]string{"a", "b"})
	if left == right {
		t.Fatalf("hashStrings should preserve caller ordering; callers must sort first")
	}

	sortedLeft := []string{"a", "b"}
	sortedRight := []string{"a", "b"}
	if hashStrings(sortedLeft) != hashStrings(sortedRight) {
		t.Fatal("hashStrings should be stable for identical sorted address lists")
	}
}

func TestHasSharedGroup(t *testing.T) {
	if !hasSharedGroup([]string{"alpha", "beta"}, []string{"gamma", "BETA"}) {
		t.Fatal("expected shared group match")
	}
	if hasSharedGroup([]string{"alpha"}, []string{"gamma"}) {
		t.Fatal("expected disjoint groups to fail")
	}
	if hasSharedGroup(nil, []string{"alpha"}) {
		t.Fatal("expected empty local groups to fail")
	}
}

func TestVerifyConnectedPeerIdentityRequiresSharedGroup(t *testing.T) {
	runtime := &nodeRuntime{
		identity: pki.Identity{PeerName: "local", Groups: []string{"alpha"}},
		verifiedPeers: staticVerifiedIdentityProvider{
			"peer-a": {PeerName: "peer-a", Groups: []string{"alpha", "beta"}},
			"peer-b": {PeerName: "peer-b", Groups: []string{"gamma"}},
		},
	}
	if _, _, err := runtime.verifyConnectedPeerIdentity(nil, "peer-a"); err != nil {
		t.Fatalf("shared-group peer rejected: %v", err)
	}
	if _, _, err := runtime.verifyConnectedPeerIdentity(nil, "peer-b"); err == nil {
		t.Fatal("disjoint-group peer should be rejected")
	}
}

func TestPeerLogFieldsIncludesVerifiedIdentity(t *testing.T) {
	peerID := libp2ppeer.ID("peer-a")
	runtime := &nodeRuntime{
		verifiedPeers: staticVerifiedIdentityProvider{
			peerID: {PeerName: "peer-a", Groups: []string{"alpha", "beta"}},
		},
	}
	fields := runtime.peerLogFields(peerID)
	if fields["peer"] != peerID.String() || fields["peerid"] != peerID.String() {
		t.Fatalf("unexpected peer fields: %+v", fields)
	}
	if fields["peername"] != "peer-a" {
		t.Fatalf("peername missing from fields: %+v", fields)
	}
	groups, ok := fields["groups"].([]string)
	if !ok || len(groups) != 2 || groups[0] != "alpha" || groups[1] != "beta" {
		t.Fatalf("groups missing from fields: %+v", fields)
	}
	fields = runtime.peerLogFields(libp2ppeer.ID("peer-b"))
	if _, ok := fields["peername"]; ok {
		t.Fatalf("unexpected peername for unresolved peer: %+v", fields)
	}
}

func TestClearVerifiedPeerIdentity(t *testing.T) {
	provider := &deletingVerifiedIdentityProvider{
		identities: map[libp2ppeer.ID]pki.Identity{
			"peer-a": {PeerName: "peer-a", Groups: []string{"alpha"}},
		},
	}
	runtime := &nodeRuntime{verifiedPeers: provider}
	runtime.clearVerifiedPeerIdentity("peer-a")
	if len(provider.deleted) != 1 || provider.deleted[0] != "peer-a" {
		t.Fatalf("expected peer-a to be deleted, got %+v", provider.deleted)
	}
	if _, ok := provider.VerifiedIdentity("peer-a"); ok {
		t.Fatal("verified identity should be removed from provider")
	}
}

func TestHasOtherActivePeerConnIgnoresDisconnectedAndClosedConns(t *testing.T) {
	conns := []peerConnState{
		testPeerConnState{id: "disconnecting"},
		testPeerConnState{id: "closed", closed: true},
	}
	if hasOtherActivePeerConn(conns, "disconnecting") {
		t.Fatal("expected no other active connection")
	}
	conns = append(conns, testPeerConnState{id: "active"})
	if !hasOtherActivePeerConn(conns, "disconnecting") {
		t.Fatal("expected active sibling connection to preserve identity")
	}
}

func TestMultiVerifiedIdentityProviderDeleteVerifiedIdentity(t *testing.T) {
	providerA := &deletingVerifiedIdentityProvider{identities: map[libp2ppeer.ID]pki.Identity{"peer-a": {PeerName: "peer-a"}}}
	providerB := &deletingVerifiedIdentityProvider{identities: map[libp2ppeer.ID]pki.Identity{"peer-a": {PeerName: "peer-a"}}}
	multi := multiVerifiedIdentityProvider{providers: []verifiedIdentityProvider{providerA, providerB}}
	multi.DeleteVerifiedIdentity("peer-a")
	if len(providerA.deleted) != 1 || len(providerB.deleted) != 1 {
		t.Fatalf("expected deletion to propagate to all providers, got A=%+v B=%+v", providerA.deleted, providerB.deleted)
	}
}
