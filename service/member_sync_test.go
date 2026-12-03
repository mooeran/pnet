package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pnet/config"
	"pnet/pki"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"gopkg.in/yaml.v3"
)

func issueTestNodeCert(t *testing.T, dir, peerName string, groups []string, caCert, caKey string) (string, string, []byte) {
	t.Helper()
	certFile := filepath.Join(dir, peerName+".crt")
	keyFile := filepath.Join(dir, peerName+".key")
	if _, err := pki.IssueNodeCert(keyFile, certFile, peerName, groups, caCert, caKey, 1, nil); err != nil {
		t.Fatalf("issue cert for %s: %v", peerName, err)
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read cert for %s: %v", peerName, err)
	}
	return certFile, keyFile, certPEM
}

func TestSyncPeersInitiatesSyncForEachPeer(t *testing.T) {
	gm := &memberSyncManager{syncQueue: make(chan libp2ppeer.ID, 8)}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var (
		mu     sync.Mutex
		called []libp2ppeer.ID
		wg     sync.WaitGroup
	)
	peers := []libp2ppeer.ID{"peer-a", "peer-b", "peer-c"}
	wg.Add(len(peers))
	gm.syncPeer = func(_ context.Context, peerID libp2ppeer.ID) error {
		defer wg.Done()
		mu.Lock()
		called = append(called, peerID)
		mu.Unlock()
		return nil
	}
	go gm.syncWorkerLoop(ctx)

	gm.syncPeers(t.Context(), peers)
	wg.Wait()

	sort.Slice(called, func(i, j int) bool { return called[i] < called[j] })
	if len(called) != len(peers) {
		t.Fatalf("syncPeer called %d times, want %d", len(called), len(peers))
	}
	for i, peerID := range peers {
		if called[i] != peerID {
			t.Fatalf("called[%d] = %q, want %q", i, called[i], peerID)
		}
	}
}

func TestPushSummariesPushesCurrentSnapshotToEachPeer(t *testing.T) {
	snapshot := MemberSummary{
		Registry: []RegistryDigest{{PeerName: "node-a", Timestamp: 11, Hash: []byte("reg-hash")}},
		Configs:  []ConfigDigest{{TargetPeerName: "node-a", IssuerPeerName: "center", Timestamp: 22, Hash: []byte("cfg-hash")}},
	}
	gm := &memberSyncManager{
		regCache: map[string]SignedRegistryRecord{
			"node-a": {Record: RegistryRecord{PeerName: "node-a", PeerID: "peer-a", Addrs: []string{"/ip4/127.0.0.1/tcp/4101/p2p/peer-a"}, X25519Pub: []byte("12345678901234567890123456789012"), Timestamp: 11}},
		},
		cfgCache: map[string]*ConfigEnvelope{
			"node-a": {TargetPeerName: "node-a", IssuerPeerName: "center", Timestamp: 22, EncryptedBlob: []byte("ciphertext"), IssuerCertPEM: []byte("cert"), Signature: []byte("sig")},
		},
	}
	peers := []libp2ppeer.ID{"peer-a", "peer-b", "peer-c"}
	var (
		mu        sync.Mutex
		called    []libp2ppeer.ID
		snapshots []MemberSummary
		wg        sync.WaitGroup
	)
	wg.Add(len(peers))
	gm.pushSummary = func(_ context.Context, peerID libp2ppeer.ID, snapshot MemberSummary) error {
		defer wg.Done()
		mu.Lock()
		called = append(called, peerID)
		snapshots = append(snapshots, snapshot)
		mu.Unlock()
		return nil
	}

	gm.pushSummaries(t.Context(), peers, snapshot, memberSummaryHash(snapshot))
	wg.Wait()

	sort.Slice(called, func(i, j int) bool { return called[i] < called[j] })
	if len(called) != len(peers) {
		t.Fatalf("pushSummary called %d times, want %d", len(called), len(peers))
	}
	for i, peerID := range peers {
		if called[i] != peerID {
			t.Fatalf("called[%d] = %q, want %q", i, called[i], peerID)
		}
	}
	for _, snapshot := range snapshots {
		if len(snapshot.Registry) != 1 || snapshot.Registry[0].PeerName != "node-a" {
			t.Fatalf("unexpected registry snapshot: %+v", snapshot.Registry)
		}
		if len(snapshot.Configs) != 1 || snapshot.Configs[0].TargetPeerName != "node-a" || snapshot.Configs[0].IssuerPeerName != "center" {
			t.Fatalf("unexpected config snapshot: %+v", snapshot.Configs)
		}
	}
}

func TestClassifyPeerSummaryFanoutUsesCacheState(t *testing.T) {
	now := time.Unix(1700000000, 0)
	localHash := [32]byte{1}
	staleHash := [32]byte{2}
	gm := &memberSyncManager{
		peerState: map[libp2ppeer.ID]peerSummaryState{
			"peer-same":    {localHash: localHash, hasLocal: true, expiresAt: now.Add(time.Minute)},
			"peer-changed": {localHash: staleHash, hasLocal: true, expiresAt: now.Add(time.Minute)},
			"peer-expired": {localHash: localHash, hasLocal: true, expiresAt: now.Add(-time.Second)},
		},
	}
	toSync, toPush := gm.classifyPeerSummaryFanout([]libp2ppeer.ID{"peer-miss", "peer-same", "peer-changed", "peer-expired"}, localHash, now)
	if len(toSync) != 2 || toSync[0] != "peer-miss" || toSync[1] != "peer-expired" {
		t.Fatalf("toSync = %v, want [peer-miss peer-expired]", toSync)
	}
	if len(toPush) != 1 || toPush[0] != "peer-changed" {
		t.Fatalf("toPush = %v, want [peer-changed]", toPush)
	}
}

func TestRememberRemoteSummarySkipsUnchangedUnexpiredDigest(t *testing.T) {
	now := time.Unix(1700000000, 0)
	hash := [32]byte{9}
	gm := &memberSyncManager{}
	if gm.rememberRemoteSummary("peer-a", hash, now) {
		t.Fatal("first rememberRemoteSummary should not be unchanged")
	}
	if !gm.rememberRemoteSummary("peer-a", hash, now.Add(time.Second)) {
		t.Fatal("second rememberRemoteSummary should be unchanged")
	}
	if gm.rememberRemoteSummary("peer-a", hash, now.Add(peerSummaryCacheTTL+time.Second)) {
		t.Fatal("expired rememberRemoteSummary should not be unchanged")
	}
}

func TestReconcileMemberSummarySchedulesConfigRetryOnFetchError(t *testing.T) {
	digest := ConfigDigest{TargetPeerName: "node-a", IssuerPeerName: "center", Timestamp: 3, Hash: []byte("cfg-hash")}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	gm := &memberSyncManager{
		cfgCache:       map[string]*ConfigEnvelope{},
		pendingCfg:     make(map[string]pendingConfigFetch),
		fetchTaskQueue: make(chan memberFetchTask, 8),
		fetchTaskSeen:  make(map[string]struct{}),
		fetchConfig: func(_ context.Context, _ libp2ppeer.ID, _ ConfigDigest) (*ConfigEnvelope, error) {
			return nil, errors.New("boom")
		},
	}
	go gm.fetchTaskWorkerLoop(ctx)

	gm.reconcileMemberSummary(t.Context(), libp2ppeer.ID("peer-upstream"), MemberSummary{Configs: []ConfigDigest{digest}})
	key := pendingConfigKey("peer-upstream", digest)
	deadline := time.Now().Add(time.Second)
	var pending pendingConfigFetch
	for {
		gm.pendingMu.Lock()
		var ok bool
		pending, ok = gm.pendingCfg[key]
		gm.pendingMu.Unlock()
		if ok {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("pending config retry %q not scheduled", key)
		}
		time.Sleep(time.Millisecond)
	}
	if got := pending.digest; got.TargetPeerName != digest.TargetPeerName || got.IssuerPeerName != digest.IssuerPeerName || got.Timestamp != digest.Timestamp {
		t.Fatalf("pending config digest = %+v, want %+v", got, digest)
	}
}

func TestRetryPendingFetchesRetriesFailedConfigDigest(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	caDir := t.TempDir()
	caCert := filepath.Join(caDir, "ca.crt")
	caKey := filepath.Join(caDir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "test-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	nodeCert := filepath.Join(caDir, "node.crt")
	nodeKey := filepath.Join(caDir, "node.key")
	if _, err := pki.IssueNodeCert(nodeKey, nodeCert, "node-a", nil, caCert, caKey, 1, nil); err != nil {
		t.Fatal(err)
	}
	rawKey, err := pki.LoadPrivateKeyFile(nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	priv := rawKey.(ed25519.PrivateKey)
	certPEM, err := os.ReadFile(nodeCert)
	if err != nil {
		t.Fatal(err)
	}
	caCerts, err := pki.LoadCertificateFile(caCert)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	for _, cert := range caCerts {
		pool.AddCert(cert)
	}
	env := &ConfigEnvelope{Version: 1, TargetPeerName: "node-b", IssuerPeerName: "node-a", EncryptedBlob: []byte("ciphertext"), Timestamp: 9, IssuerCertPEM: certPEM}
	env.Signature = ed25519.Sign(priv, configEnvelopeSignable(*env))
	digest, err := configDigestFor(env)
	if err != nil {
		t.Fatal(err)
	}
	gm := &memberSyncManager{
		runtime:        &nodeRuntime{cfg: &config.Config{}, identity: pki.Identity{PeerName: "receiver"}},
		caPool:         pool,
		cfgCache:       map[string]*ConfigEnvelope{},
		fetchTaskQueue: make(chan memberFetchTask, 8),
		fetchTaskSeen:  make(map[string]struct{}),
		pendingCfg: map[string]pendingConfigFetch{
			pendingConfigKey("peer-upstream", digest): {peerID: "peer-upstream", digest: digest, nextAttempt: time.Unix(1700000000, 0)},
		},
	}
	go gm.fetchTaskWorkerLoop(ctx)
	var attempts atomic.Int32
	gm.fetchConfig = func(_ context.Context, _ libp2ppeer.ID, got ConfigDigest) (*ConfigEnvelope, error) {
		attempts.Add(1)
		if got.TargetPeerName != digest.TargetPeerName || got.IssuerPeerName != digest.IssuerPeerName || got.Timestamp != digest.Timestamp {
			t.Errorf("unexpected digest: %+v", got)
		}
		return env, nil
	}

	gm.retryPendingFetches(t.Context(), time.Unix(1700000001, 0))
	deadline := time.Now().Add(time.Second)
	key := pendingConfigKey("peer-upstream", digest)
	var got *ConfigEnvelope
	var stillPending bool
	for {
		gm.cfgMu.RLock()
		got = gm.cfgCache[env.TargetPeerName]
		gm.cfgMu.RUnlock()
		gm.pendingMu.Lock()
		_, stillPending = gm.pendingCfg[key]
		gm.pendingMu.Unlock()
		if got != nil && got.IssuerPeerName == env.IssuerPeerName && got.Timestamp == env.Timestamp && !stillPending {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("retried config not applied: envelope=%v pending=%v attempts=%d", got, stillPending, attempts.Load())
		}
		time.Sleep(time.Millisecond)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("fetchConfig attempts = %d, want 1", got)
	}
}

func TestEnqueueConfigFetchDeduplicatesSameTask(t *testing.T) {
	digest := ConfigDigest{TargetPeerName: "node-a", IssuerPeerName: "center", Timestamp: 3}
	gm := &memberSyncManager{
		fetchTaskQueue: make(chan memberFetchTask, 8),
		fetchTaskSeen:  make(map[string]struct{}),
	}
	if !gm.enqueueConfigFetch("peer-upstream", digest) {
		t.Fatal("first enqueueConfigFetch should succeed")
	}
	if gm.enqueueConfigFetch("peer-upstream", digest) {
		t.Fatal("second enqueueConfigFetch should be deduplicated")
	}
	if len(gm.fetchTaskQueue) != 1 {
		t.Fatalf("fetchTaskQueue length = %d, want 1", len(gm.fetchTaskQueue))
	}
	queued := <-gm.fetchTaskQueue
	gm.finishFetchTask(queued.key)
	if !gm.enqueueConfigFetch("peer-upstream", digest) {
		t.Fatal("enqueueConfigFetch should succeed again after task completion")
	}
}

func TestMemberSummarySnapshotIncludesRegistryAndConfig(t *testing.T) {
	gm := &memberSyncManager{
		regCache: map[string]SignedRegistryRecord{
			"node-a": {Record: RegistryRecord{PeerName: "node-a", PeerID: "peer-a", Addrs: []string{"/ip4/127.0.0.1/tcp/4101/p2p/peer-a"}, X25519Pub: []byte("12345678901234567890123456789012"), Timestamp: 11}},
		},
		cfgCache: map[string]*ConfigEnvelope{
			"node-a": {TargetPeerName: "node-a", IssuerPeerName: "center", Timestamp: 22, EncryptedBlob: []byte("ciphertext"), IssuerCertPEM: []byte("cert"), Signature: []byte("sig")},
		},
	}

	snapshot := gm.memberSummarySnapshot()
	if len(snapshot.Registry) != 1 {
		t.Fatalf("registry digest count = %d, want 1", len(snapshot.Registry))
	}
	if snapshot.Registry[0].PeerName != "node-a" || snapshot.Registry[0].Timestamp != 11 {
		t.Fatalf("unexpected registry digest: %+v", snapshot.Registry[0])
	}
	if len(snapshot.Configs) != 1 {
		t.Fatalf("config digest count = %d, want 1", len(snapshot.Configs))
	}
	if snapshot.Configs[0].TargetPeerName != "node-a" || snapshot.Configs[0].IssuerPeerName != "center" || snapshot.Configs[0].Timestamp != 22 {
		t.Fatalf("unexpected config digest: %+v", snapshot.Configs[0])
	}
}

func TestMemberSummarySnapshotForPeerFiltersConfigDigestsBySharedGroup(t *testing.T) {
	caDir := t.TempDir()
	caCert := filepath.Join(caDir, "ca.crt")
	caKey := filepath.Join(caDir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "test-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	_, _, alphaCertPEM := issueTestNodeCert(t, caDir, "node-alpha", []string{"alpha"}, caCert, caKey)
	_, _, betaCertPEM := issueTestNodeCert(t, caDir, "node-beta", []string{"beta"}, caCert, caKey)
	caCerts, err := pki.LoadCertificateFile(caCert)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	for _, cert := range caCerts {
		pool.AddCert(cert)
	}
	requester := libp2ppeer.ID("peer-requester")
	gm := &memberSyncManager{
		runtime: &nodeRuntime{
			identity: pki.Identity{PeerName: "center", Groups: []string{"ops"}},
			verifiedPeers: staticVerifiedIdentityProvider{
				requester: {PeerName: "requester", Groups: []string{"alpha", "ops"}},
			},
		},
		caPool: pool,
		regCache: map[string]SignedRegistryRecord{
			"node-alpha": {Record: RegistryRecord{PeerName: "node-alpha"}, CertPEM: alphaCertPEM},
			"node-beta":  {Record: RegistryRecord{PeerName: "node-beta"}, CertPEM: betaCertPEM},
		},
		cfgCache: map[string]*ConfigEnvelope{
			"node-alpha": {TargetPeerName: "node-alpha", IssuerPeerName: "center", Timestamp: 1, EncryptedBlob: []byte("a")},
			"node-beta":  {TargetPeerName: "node-beta", IssuerPeerName: "center", Timestamp: 2, EncryptedBlob: []byte("b")},
		},
	}

	snapshot := gm.memberSummarySnapshotForPeer(requester)
	if len(snapshot.Configs) != 1 {
		t.Fatalf("config digest count = %d, want 1", len(snapshot.Configs))
	}
	if snapshot.Configs[0].TargetPeerName != "node-alpha" {
		t.Fatalf("unexpected visible config digest: %+v", snapshot.Configs[0])
	}
}

func TestCanPeerAccessConfigRequiresSharedGroup(t *testing.T) {
	caDir := t.TempDir()
	caCert := filepath.Join(caDir, "ca.crt")
	caKey := filepath.Join(caDir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "test-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	_, _, alphaCertPEM := issueTestNodeCert(t, caDir, "node-alpha", []string{"alpha"}, caCert, caKey)
	_, _, betaCertPEM := issueTestNodeCert(t, caDir, "node-beta", []string{"beta"}, caCert, caKey)
	caCerts, err := pki.LoadCertificateFile(caCert)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	for _, cert := range caCerts {
		pool.AddCert(cert)
	}
	peerID := libp2ppeer.ID("peer-requester")
	gm := &memberSyncManager{
		runtime: &nodeRuntime{
			identity: pki.Identity{PeerName: "center", Groups: []string{"ops"}},
			verifiedPeers: staticVerifiedIdentityProvider{
				peerID: {PeerName: "requester", Groups: []string{"alpha"}},
			},
		},
		caPool: pool,
		regCache: map[string]SignedRegistryRecord{
			"node-alpha": {Record: RegistryRecord{PeerName: "node-alpha"}, CertPEM: alphaCertPEM},
			"node-beta":  {Record: RegistryRecord{PeerName: "node-beta"}, CertPEM: betaCertPEM},
		},
	}
	if !gm.canPeerAccessConfig(peerID, "node-alpha") {
		t.Fatal("expected shared-group config access")
	}
	if gm.canPeerAccessConfig(peerID, "node-beta") {
		t.Fatal("expected disjoint-group config access denial")
	}
}

func TestReconcileMemberSummaryFetchesNewerRegistryAndConfig(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	caDir := t.TempDir()
	caCert := filepath.Join(caDir, "ca.crt")
	caKey := filepath.Join(caDir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "test-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	nodeCert := filepath.Join(caDir, "node.crt")
	nodeKey := filepath.Join(caDir, "node.key")
	peerID, err := pki.IssueNodeCert(nodeKey, nodeCert, "node-a", []string{"alpha"}, caCert, caKey, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := pki.LoadPrivateKeyFile(nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	priv := rawKey.(ed25519.PrivateKey)
	certPEM, err := os.ReadFile(nodeCert)
	if err != nil {
		t.Fatal(err)
	}
	_, x25519Pub, err := pki.DeriveX25519FromEd25519(priv)
	if err != nil {
		t.Fatal(err)
	}
	caCerts, err := pki.LoadCertificateFile(caCert)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	for _, cert := range caCerts {
		pool.AddCert(cert)
	}

	rec := RegistryRecord{PeerName: "node-a", PeerID: peerID, Addrs: []string{"/ip4/127.0.0.1/tcp/4101/p2p/" + peerID}, X25519Pub: x25519Pub[:], Timestamp: 7}
	recBytes, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	signedRec := SignedRegistryRecord{Record: rec, CertPEM: certPEM, Signature: ed25519.Sign(priv, recBytes)}
	regDigest, err := registryDigestFor(signedRec)
	if err != nil {
		t.Fatal(err)
	}

	env := &ConfigEnvelope{Version: 1, TargetPeerName: "node-a", IssuerPeerName: "node-a", EncryptedBlob: []byte("ciphertext"), Timestamp: 9, IssuerCertPEM: certPEM}
	env.Signature = ed25519.Sign(priv, configEnvelopeSignable(*env))
	confDigest, err := configDigestFor(env)
	if err != nil {
		t.Fatal(err)
	}

	runtime := &nodeRuntime{
		cfg:      &config.Config{},
		identity: pki.Identity{PeerName: "receiver"},
		registry: newCenterRegistry(),
		verifiedPeers: staticVerifiedIdentityProvider{
			"peer-upstream": {PeerName: "upstream", Groups: []string{"alpha"}},
		},
	}
	gm := &memberSyncManager{
		runtime:        runtime,
		caPool:         pool,
		regCache:       map[string]SignedRegistryRecord{},
		cfgCache:       map[string]*ConfigEnvelope{},
		fetchTaskQueue: make(chan memberFetchTask, 8),
		fetchTaskSeen:  make(map[string]struct{}),
	}
	go gm.fetchTaskWorkerLoop(ctx)
	var fetchedRegistry, fetchedConfig int
	var wg sync.WaitGroup
	wg.Add(2)
	gm.fetchRegistry = func(_ context.Context, _ libp2ppeer.ID, digest RegistryDigest) (*SignedRegistryRecord, error) {
		defer wg.Done()
		fetchedRegistry++
		if digest.PeerName != regDigest.PeerName {
			t.Fatalf("unexpected registry digest: %+v", digest)
		}
		return &signedRec, nil
	}
	gm.fetchConfig = func(_ context.Context, _ libp2ppeer.ID, digest ConfigDigest) (*ConfigEnvelope, error) {
		defer wg.Done()
		fetchedConfig++
		if digest.TargetPeerName != confDigest.TargetPeerName {
			t.Fatalf("unexpected config digest: %+v", digest)
		}
		return env, nil
	}

	gm.reconcileMemberSummary(t.Context(), libp2ppeer.ID("peer-upstream"), MemberSummary{
		Registry: []RegistryDigest{regDigest},
		Configs:  []ConfigDigest{confDigest},
	})
	wg.Wait()
	deadline := time.Now().Add(time.Second)
	var hasRegistry bool
	var gotConfig *ConfigEnvelope
	for {
		gm.regMu.RLock()
		_, hasRegistry = gm.regCache["node-a"]
		gm.regMu.RUnlock()
		gm.cfgMu.RLock()
		gotConfig = gm.cfgCache["node-a"]
		gm.cfgMu.RUnlock()
		if hasRegistry && gotConfig != nil && gotConfig.IssuerPeerName == "node-a" && gotConfig.Timestamp == 9 {
			break
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}

	if fetchedRegistry != 1 {
		t.Fatalf("fetchRegistry called %d times, want 1", fetchedRegistry)
	}
	if fetchedConfig != 1 {
		t.Fatalf("fetchConfig called %d times, want 1", fetchedConfig)
	}
	if !hasRegistry {
		t.Fatal("regCache missing fetched registry record")
	}
	if gotConfig == nil || gotConfig.IssuerPeerName != "node-a" || gotConfig.Timestamp != 9 {
		t.Fatalf("cfgCache missing fetched config envelope: %+v", gotConfig)
	}
}

func TestPublishAllKnownConfigsPublishesEachTarget(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "node-a.yml"), []byte("resources:\n  - name: a-db\n    target: 127.0.0.1:5432\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "node-b.yml"), []byte("resources:\n  - name: b-db\n    target: 127.0.0.1:6432\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	runtime := &nodeRuntime{
		cfg: &config.Config{
			P2P: config.P2PConfig{
				ConfigDir: configDir,
				Policy: config.PolicyConfig{
					DeniedPeerNames: []string{"evil"},
				},
			},
		},
		identity: pki.Identity{PeerName: "center", Roles: []string{"config-admin", "policy-admin"}},
	}
	gm := &memberSyncManager{
		runtime:  runtime,
		privKey:  priv,
		certPEM:  []byte("cert"),
		regCache: map[string]SignedRegistryRecord{},
		cfgCache: map[string]*ConfigEnvelope{},
	}

	targetPrivs := map[string]ed25519.PrivateKey{}
	for _, target := range []string{"node-a", "node-b", "center"} {
		_, targetPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		targetPrivs[target] = targetPriv
		_, x25519Pub, err := pki.DeriveX25519FromEd25519(targetPriv)
		if err != nil {
			t.Fatal(err)
		}
		gm.regCache[target] = SignedRegistryRecord{Record: RegistryRecord{PeerName: target, PeerID: target, X25519Pub: x25519Pub[:]}}
	}

	if err := gm.publishAllKnownConfigs(t.Context()); err != nil {
		t.Fatalf("publishAllKnownConfigs: %v", err)
	}
	if len(gm.cfgCache) != 2 {
		t.Fatalf("cfgCache has %d entries, want 2", len(gm.cfgCache))
	}

	targets := make([]string, 0, len(gm.cfgCache))
	for target := range gm.cfgCache {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	if got := targets; len(got) != 2 || got[0] != "node-a" || got[1] != "node-b" {
		t.Fatalf("published targets = %v, want [node-a node-b]", got)
	}

	for target, env := range gm.cfgCache {
		plaintext, err := pki.ECIESDecrypt(targetPrivs[target], env.EncryptedBlob)
		if err != nil {
			t.Fatalf("decrypt target %s: %v", target, err)
		}
		var remote config.Config
		if err := yaml.Unmarshal(plaintext, &remote); err != nil {
			t.Fatalf("unmarshal target %s config: %v", target, err)
		}
		if len(remote.Resources) != 1 {
			t.Fatalf("target %s resources = %d, want 1", target, len(remote.Resources))
		}
		if len(remote.P2P.Policy.DeniedPeerNames) != 0 || len(remote.P2P.Policy.DeniedGroups) != 0 {
			t.Fatalf("target %s config gossip unexpectedly contains policy: %+v", target, remote.P2P.Policy)
		}
	}
}

func TestPublishTargetConfigIfChangedSkipsUnchangedAndPublishesDelete(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "node-a.yml")
	if err := os.WriteFile(configPath, []byte("resources:\n  - name: a-db\n    target: 127.0.0.1:5432\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, targetPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, x25519Pub, err := pki.DeriveX25519FromEd25519(targetPriv)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &nodeRuntime{
		cfg:      &config.Config{P2P: config.P2PConfig{ConfigDir: configDir}},
		identity: pki.Identity{PeerName: "center", Roles: []string{"config-admin"}},
	}
	gm := &memberSyncManager{
		runtime:         runtime,
		privKey:         priv,
		certPEM:         []byte("cert"),
		regCache:        map[string]SignedRegistryRecord{"node-a": {Record: RegistryRecord{PeerName: "node-a", PeerID: "node-a", X25519Pub: x25519Pub[:]}}},
		cfgCache:        map[string]*ConfigEnvelope{},
		cfgPublishedSum: make(map[string][32]byte),
	}

	if err := gm.publishTargetConfigIfChanged(t.Context(), "node-a"); err != nil {
		t.Fatalf("first publishTargetConfigIfChanged: %v", err)
	}
	first := gm.cfgCache["node-a"]
	if first == nil {
		t.Fatal("cfgCache missing first envelope")
	}
	if err := gm.publishTargetConfigIfChanged(t.Context(), "node-a"); err != nil {
		t.Fatalf("second publishTargetConfigIfChanged: %v", err)
	}
	if gm.cfgCache["node-a"] != first {
		t.Fatal("unchanged publish should not replace cached envelope")
	}

	if err := os.WriteFile(configPath, []byte("resources:\n  - name: a-db-2\n    target: 127.0.0.1:6432\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := gm.publishTargetConfigIfChanged(t.Context(), "node-a"); err != nil {
		t.Fatalf("publish after file change: %v", err)
	}
	second := gm.cfgCache["node-a"]
	if second == nil || second == first {
		t.Fatal("file change should replace cached envelope")
	}

	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	if err := gm.publishTargetConfigIfChanged(t.Context(), "node-a"); err != nil {
		t.Fatalf("publish after delete: %v", err)
	}
	third := gm.cfgCache["node-a"]
	if third == nil || third == second {
		t.Fatal("delete should replace cached envelope")
	}

	plaintext, err := pki.ECIESDecrypt(targetPriv, third.EncryptedBlob)
	if err != nil {
		t.Fatalf("decrypt delete envelope: %v", err)
	}
	var remote config.Config
	if err := yaml.Unmarshal(plaintext, &remote); err != nil {
		t.Fatalf("unmarshal delete envelope: %v", err)
	}
	if len(remote.Resources) != 0 || remote.Socks5.Enabled || remote.Http.Enabled || remote.Sni.Enabled {
		t.Fatalf("delete envelope should carry empty supplement, got %+v", remote)
	}
}

func TestPublishOwnRegistryRecordSkipsUnchangedUnlessForced(t *testing.T) {
	gm := &memberSyncManager{}
	gm.regCache = map[string]SignedRegistryRecord{}

	signed1 := SignedRegistryRecord{
		Record: RegistryRecord{
			PeerName:  "self",
			PeerID:    "peer-id-1",
			Addrs:     []string{"/ip4/127.0.0.1/tcp/4101/p2p/peer-id-1"},
			X25519Pub: []byte("12345678901234567890123456789012"),
			Timestamp: 100,
		},
		CertPEM:   []byte("cert"),
		Signature: []byte("sig1"),
	}
	if err := gm.publishOwnRegistryRecord(t.Context(), signed1, false); err != nil {
		t.Fatalf("first publishOwnRegistryRecord: %v", err)
	}
	if got := gm.regCache["self"]; got.Signature == nil || string(got.Signature) != "sig1" {
		t.Fatalf("regCache after first publish = %+v", got)
	}

	signed2 := signed1
	signed2.Record.Timestamp = 101
	signed2.Signature = []byte("sig2")
	if err := gm.publishOwnRegistryRecord(t.Context(), signed2, false); err != nil {
		t.Fatalf("second publishOwnRegistryRecord: %v", err)
	}
	if got := gm.regCache["self"]; string(got.Signature) != "sig1" {
		t.Fatalf("unchanged reannounce should not replace cached record: %+v", got)
	}

	if err := gm.publishOwnRegistryRecord(t.Context(), signed2, true); err != nil {
		t.Fatalf("forced publishOwnRegistryRecord: %v", err)
	}
	if got := gm.regCache["self"]; string(got.Signature) != "sig2" {
		t.Fatalf("forced keepalive should replace cached record: %+v", got)
	}

	signed3 := signed2
	signed3.Record.Addrs = []string{"/ip4/127.0.0.1/tcp/4201/p2p/peer-id-1"}
	if err := gm.publishOwnRegistryRecord(t.Context(), signed3, false); err != nil {
		t.Fatalf("publish after addr change: %v", err)
	}
	if got := gm.regCache["self"]; string(got.Signature) != "sig2" || got.Record.Addrs[0] != "/ip4/127.0.0.1/tcp/4201/p2p/peer-id-1" {
		t.Fatalf("regCache not updated after addr change: %+v", got.Record)
	}
}

func TestProcessRegistryRecordUpdatesRegistry(t *testing.T) {
	caDir := t.TempDir()
	caCert := filepath.Join(caDir, "ca.crt")
	caKey := filepath.Join(caDir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "test-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	nodeCert := filepath.Join(caDir, "node.crt")
	nodeKey := filepath.Join(caDir, "node.key")
	peerID, err := pki.IssueNodeCert(nodeKey, nodeCert, "node-a", nil, caCert, caKey, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := pki.LoadPrivateKeyFile(nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	priv := rawKey.(ed25519.PrivateKey)
	_, x25519Pub, err := pki.DeriveX25519FromEd25519(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(nodeCert)
	if err != nil {
		t.Fatal(err)
	}
	caCerts, err := pki.LoadCertificateFile(caCert)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	for _, cert := range caCerts {
		pool.AddCert(cert)
	}
	runtime := &nodeRuntime{registry: newCenterRegistry()}
	gm := &memberSyncManager{
		runtime:  runtime,
		caPool:   pool,
		regCache: map[string]SignedRegistryRecord{},
	}
	rec := RegistryRecord{PeerName: "node-a", PeerID: peerID, Addrs: []string{"/ip4/127.0.0.1/tcp/4101/p2p/" + peerID}, X25519Pub: x25519Pub[:], Timestamp: 1}
	recBytes, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	signed := SignedRegistryRecord{Record: rec, CertPEM: certPEM, Signature: ed25519.Sign(priv, recBytes)}

	gm.processRegistryRecord(t.Context(), signed)
	stored, ok := runtime.registry.get("node-a")
	if !ok {
		t.Fatal("registry missing node-a")
	}
	if stored.PeerID != peerID {
		t.Fatalf("stored peerid = %q, want %q", stored.PeerID, peerID)
	}
	if _, err := libp2ppeer.Decode(stored.PeerID); err != nil {
		t.Fatalf("stored peerid invalid: %v", err)
	}
	if _, ok := gm.regCache["node-a"]; !ok {
		t.Fatal("regCache missing node-a")
	}
	if want := time.Unix(1, 0); !stored.SeenAt.Equal(want) {
		t.Fatalf("SeenAt = %v, want announcement time %v", stored.SeenAt, want)
	}
}

func TestProcessRegistryRecordStaleAnnouncementDoesNotRefreshPresence(t *testing.T) {
	caDir := t.TempDir()
	caCert := filepath.Join(caDir, "ca.crt")
	caKey := filepath.Join(caDir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "test-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	nodeCert := filepath.Join(caDir, "node.crt")
	nodeKey := filepath.Join(caDir, "node.key")
	peerID, err := pki.IssueNodeCert(nodeKey, nodeCert, "gone-peer", nil, caCert, caKey, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := pki.LoadPrivateKeyFile(nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	priv := rawKey.(ed25519.PrivateKey)
	_, x25519Pub, err := pki.DeriveX25519FromEd25519(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(nodeCert)
	if err != nil {
		t.Fatal(err)
	}
	caCerts, err := pki.LoadCertificateFile(caCert)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	for _, cert := range caCerts {
		pool.AddCert(cert)
	}
	runtime := &nodeRuntime{registry: newCenterRegistry()}
	gm := &memberSyncManager{
		runtime:  runtime,
		caPool:   pool,
		regCache: map[string]SignedRegistryRecord{},
	}
	oldTS := time.Now().Add(-2 * time.Hour).Unix()
	rec := RegistryRecord{
		PeerName:  "gone-peer",
		PeerID:    peerID,
		Addrs:     []string{"/ip4/127.0.0.1/tcp/4101/p2p/" + peerID},
		X25519Pub: x25519Pub[:],
		Timestamp: oldTS,
	}
	recBytes, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	signed := SignedRegistryRecord{Record: rec, CertPEM: certPEM, Signature: ed25519.Sign(priv, recBytes)}

	gm.processRegistryRecord(t.Context(), signed)

	stored, ok := runtime.registry.get("gone-peer")
	if !ok {
		t.Fatal("registry missing gone-peer")
	}
	wantSeen := time.Unix(oldTS, 0)
	if !stored.SeenAt.Equal(wantSeen) {
		t.Fatalf("SeenAt = %v, want signed announcement time %v", stored.SeenAt, wantSeen)
	}
	if presenceFresh(stored.SeenAt, time.Now()) {
		t.Fatal("stale signed announcement should not count as present")
	}
	if stored.ExpiresAt.Before(time.Now()) {
		t.Fatalf("dial cache should still be usable: expires=%v", stored.ExpiresAt)
	}

	ctrlPath := filepath.Join(t.TempDir(), "center.yml")
	ctrlYAML := `p2p:
  ca_files: [/etc/pnet/ca.crt]
  node_cert_file: /etc/pnet/center.crt
  node_key_file: /etc/pnet/center.key
web_ui:
  enabled: true
  listen: "127.0.0.1:0"
  token: "stale-announce-test-token-12"
`
	if err := os.WriteFile(ctrlPath, []byte(ctrlYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(ctrlPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rt := newNodeRuntime(cfg, nil, pki.Identity{PeerName: "center", PeerID: "12D3KooWCenter"}, nil)
	rt.registry = runtime.registry
	backend, err := newWebUIBackend(context.Background(), rt, nil, ctrlPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range backend.Nodes() {
		if n.PeerName != "gone-peer" {
			continue
		}
		if n.Status != "offline" || n.ConnSummary != "离线" {
			t.Fatalf("stale gossip peer should be offline in UI: %+v", n)
		}
		return
	}
	t.Fatal("gone-peer not found in Web UI nodes")
}

func setupSignedRegistryTestPeer(t *testing.T, peerName string) (*memberSyncManager, *nodeRuntime, ed25519.PrivateKey, []byte, string, []byte) {
	t.Helper()
	caDir := t.TempDir()
	caCert := filepath.Join(caDir, "ca.crt")
	caKey := filepath.Join(caDir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "test-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	nodeCert := filepath.Join(caDir, "node.crt")
	nodeKey := filepath.Join(caDir, "node.key")
	peerID, err := pki.IssueNodeCert(nodeKey, nodeCert, peerName, nil, caCert, caKey, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := pki.LoadPrivateKeyFile(nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	priv := rawKey.(ed25519.PrivateKey)
	_, x25519Pub, err := pki.DeriveX25519FromEd25519(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(nodeCert)
	if err != nil {
		t.Fatal(err)
	}
	caCerts, err := pki.LoadCertificateFile(caCert)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	for _, cert := range caCerts {
		pool.AddCert(cert)
	}
	runtime := &nodeRuntime{registry: newCenterRegistry()}
	gm := &memberSyncManager{
		runtime:  runtime,
		caPool:   pool,
		regCache: map[string]SignedRegistryRecord{},
	}
	return gm, runtime, priv, certPEM, peerID, x25519Pub[:]
}

func signedRegistryRecordForTest(t *testing.T, priv ed25519.PrivateKey, certPEM []byte, peerName, peerID string, x25519Pub []byte, timestamp int64) SignedRegistryRecord {
	t.Helper()
	rec := RegistryRecord{
		PeerName:  peerName,
		PeerID:    peerID,
		Addrs:     []string{"/ip4/127.0.0.1/tcp/4101/p2p/" + peerID},
		X25519Pub: x25519Pub,
		Timestamp: timestamp,
	}
	recBytes, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return SignedRegistryRecord{Record: rec, CertPEM: certPEM, Signature: ed25519.Sign(priv, recBytes)}
}

func TestProcessRegistryRecordRejectsInvalidAnnouncementTimestamp(t *testing.T) {
	gm, runtime, priv, certPEM, peerID, x25519Pub := setupSignedRegistryTestPeer(t, "ts-peer")

	cases := []struct {
		name string
		ts   int64
	}{
		{name: "zero", ts: 0},
		{name: "negative", ts: -1},
		{name: "far_future", ts: time.Now().Add(2 * time.Hour).Unix()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gm.regCache = map[string]SignedRegistryRecord{}
			runtime.registry = newCenterRegistry()
			signed := signedRegistryRecordForTest(t, priv, certPEM, "ts-peer", peerID, x25519Pub, tc.ts)
			gm.processRegistryRecord(t.Context(), signed)
			if _, ok := gm.regCache["ts-peer"]; ok {
				t.Fatal("invalid timestamp should not advance regCache")
			}
			if _, ok := runtime.registry.get("ts-peer"); ok {
				t.Fatal("invalid timestamp should not upsert registry record")
			}
		})
	}
}

func TestProcessRegistryRecordReplacesUnusableCachedTimestamp(t *testing.T) {
	gm, runtime, priv, certPEM, peerID, x25519Pub := setupSignedRegistryTestPeer(t, "skew-peer")
	poisonTS := time.Now().Add(2 * time.Hour).Unix()
	gm.regCache["skew-peer"] = SignedRegistryRecord{
		Record: RegistryRecord{
			PeerName:  "skew-peer",
			PeerID:    peerID,
			Addrs:     []string{"/ip4/127.0.0.1/tcp/4101/p2p/" + peerID},
			X25519Pub: x25519Pub,
			Timestamp: poisonTS,
		},
	}

	goodTS := time.Now().Add(-10 * time.Minute).Unix()
	signed := signedRegistryRecordForTest(t, priv, certPEM, "skew-peer", peerID, x25519Pub, goodTS)
	gm.processRegistryRecord(t.Context(), signed)

	if got, ok := gm.regCache["skew-peer"]; !ok || got.Record.Timestamp != goodTS {
		t.Fatalf("regCache = %+v, want timestamp %d", got.Record, goodTS)
	}
	stored, ok := runtime.registry.get("skew-peer")
	if !ok {
		t.Fatal("registry missing skew-peer")
	}
	wantSeen := time.Unix(goodTS, 0)
	if !stored.SeenAt.Equal(wantSeen) {
		t.Fatalf("SeenAt = %v, want %v", stored.SeenAt, wantSeen)
	}
	if presenceFresh(stored.SeenAt, time.Now()) {
		t.Fatal("replaced stale announcement should not count as present")
	}
}

func TestMemberSummaryFetchRecoversUnusableCachedRegistryTimestamp(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gm, runtime, priv, certPEM, peerID, x25519Pub := setupSignedRegistryTestPeer(t, "skew-peer")
	poisonTS := time.Now().Add(2 * time.Hour).Unix()
	gm.regCache["skew-peer"] = SignedRegistryRecord{
		Record: RegistryRecord{
			PeerName:  "skew-peer",
			PeerID:    peerID,
			Addrs:     []string{"/ip4/127.0.0.1/tcp/4101/p2p/" + peerID},
			X25519Pub: x25519Pub,
			Timestamp: poisonTS,
		},
	}

	goodTS := time.Now().Add(-10 * time.Minute).Unix()
	signed := signedRegistryRecordForTest(t, priv, certPEM, "skew-peer", peerID, x25519Pub, goodTS)
	regDigest, err := registryDigestFor(signed)
	if err != nil {
		t.Fatal(err)
	}

	gm.fetchTaskQueue = make(chan memberFetchTask, 8)
	gm.fetchTaskSeen = make(map[string]struct{})
	go gm.fetchTaskWorkerLoop(ctx)

	var fetched int
	var wg sync.WaitGroup
	wg.Add(1)
	gm.fetchRegistry = func(_ context.Context, _ libp2ppeer.ID, digest RegistryDigest) (*SignedRegistryRecord, error) {
		defer wg.Done()
		fetched++
		if digest.PeerName != "skew-peer" {
			t.Fatalf("unexpected digest: %+v", digest)
		}
		return &signed, nil
	}

	gm.reconcileMemberSummary(t.Context(), libp2ppeer.ID("peer-upstream"), MemberSummary{
		Registry: []RegistryDigest{regDigest},
	})
	wg.Wait()

	if fetched != 1 {
		t.Fatalf("fetchRegistry called %d times, want 1", fetched)
	}
	deadline := time.Now().Add(time.Second)
	var got SignedRegistryRecord
	var ok bool
	for {
		gm.regMu.RLock()
		got, ok = gm.regCache["skew-peer"]
		gm.regMu.RUnlock()
		if ok && got.Record.Timestamp == goodTS {
			break
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !ok || got.Record.Timestamp != goodTS {
		t.Fatalf("regCache = %+v, want timestamp %d", got.Record, goodTS)
	}
	stored, ok := runtime.registry.get("skew-peer")
	if !ok {
		t.Fatal("registry missing skew-peer")
	}
	if stored.SeenAt.IsZero() || presenceFresh(stored.SeenAt, time.Now()) {
		t.Fatalf("recovered stale announcement should not look present: SeenAt=%v", stored.SeenAt)
	}
}
