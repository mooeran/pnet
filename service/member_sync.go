package service

// member_sync.go — member-sync anti-entropy plus targeted fetch for registry,
// config, and policy state.
//
// Security model
//
//   - Every registry/config/policy object is signed with the sender's Ed25519 key.
//   - The sender includes their certificate PEM; we verify it against our CA
//     pool before accepting any message.
//   - Config envelopes are ECIES-encrypted for the target peer; relay nodes
//     cache and forward the blob without being able to read it.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"pnet/config"
	"pnet/configmerge"
	"pnet/pki"

	"github.com/libp2p/go-libp2p/core/network"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
)

const (
	registryScanInterval = 5 * time.Second
	// registryFallbackInterval republishes this node's signed registry record
	// even when its addresses are unchanged. Receivers use that announcement
	// as liveness for the Web UI (see presenceOnlineTTL).
	registryFallbackInterval  = 30 * time.Second
	configScanInterval        = 5 * time.Second
	configFallbackInterval    = 10 * time.Minute
	policyScanInterval        = 5 * time.Second
	policyFallbackInterval    = 10 * time.Minute
	pendingFetchRetryInterval = 10 * time.Second
	peerSummaryCacheTTL       = 10 * time.Minute
	syncStreamTimeout         = 10 * time.Second
)

var errTargetNotInRegistry = errors.New("target not found in registry cache")

type configFileState struct {
	modTime time.Time
	size    int64
}

type peerSummaryState struct {
	localHash  [32]byte
	hasLocal   bool
	remoteHash [32]byte
	hasRemote  bool
	expiresAt  time.Time
}

type pendingRegistryFetch struct {
	peerID      libp2ppeer.ID
	digest      RegistryDigest
	nextAttempt time.Time
}

type pendingConfigFetch struct {
	peerID      libp2ppeer.ID
	digest      ConfigDigest
	nextAttempt time.Time
}

type memberFetchTask struct {
	key            string
	peerID         libp2ppeer.ID
	registryDigest *RegistryDigest
	configDigest   *ConfigDigest
	crlDigest      *CRLDigest
}

// supersededRegistryRecord identifies one signed registry announcement that was
// displaced and must not be fetched or applied again.
type supersededRegistryRecord struct {
	timestamp int64
	hash      [32]byte
}

// memberSyncManager owns the member-sync state and all related caches.
type memberSyncManager struct {
	runtime   *nodeRuntime
	privKey   ed25519.PrivateKey
	certPEM   []byte
	caPool    *x509.CertPool
	startOnce sync.Once

	syncPeer       func(context.Context, libp2ppeer.ID) error
	pushSummary    func(context.Context, libp2ppeer.ID, MemberSummary) error
	fetchRegistry  func(context.Context, libp2ppeer.ID, RegistryDigest) (*SignedRegistryRecord, error)
	fetchConfig    func(context.Context, libp2ppeer.ID, ConfigDigest) (*ConfigEnvelope, error)
	syncQueue      chan libp2ppeer.ID
	fetchTaskQueue chan memberFetchTask
	peerStateMu    sync.Mutex
	peerState      map[libp2ppeer.ID]peerSummaryState
	fetchTaskMu    sync.Mutex
	fetchTaskSeen  map[string]struct{}
	pendingMu      sync.Mutex
	pendingReg     map[string]pendingRegistryFetch
	pendingCfg     map[string]pendingConfigFetch

	// regCache: peername → latest verified SignedRegistryRecord
	regMu    sync.RWMutex
	regCache map[string]SignedRegistryRecord
	// regSuperseded: peername → registry announcements that must not be refetched
	// or re-ingested after a corrected lower timestamp displaces an unusable future.
	regSupersededMu sync.Mutex
	regSuperseded   map[string][]supersededRegistryRecord
	// regPublishMu serializes change-driven registry publication decisions.
	regPublishMu    sync.Mutex
	regPublishedSum [32]byte
	regLastTS       int64

	// cfgCache: targetPeerName → latest ConfigEnvelope for that target
	// (cached for relay regardless of whether this node is the target)
	cfgMu    sync.RWMutex
	cfgCache map[string]*ConfigEnvelope
	// cfgPublishMu serializes change-driven config publication decisions.
	cfgPublishMu    sync.Mutex
	cfgPublishedSum map[string][32]byte
	cfgFileState    map[string]configFileState
	aclFileState    configFileState
	hasACLFile      bool
	cfgLastTS       map[string]int64
	// targetPublishLocks serializes concurrent publishTargetConfigIfChanged
	// calls per target peer so an older snapshot cannot overwrite a newer one.
	targetPublishMu    sync.Mutex
	targetPublishLocks map[string]*sync.Mutex
}

// newMemberSyncManager creates the manager or returns the existing runtime-owned
// instance when one has already been initialized.
func newMemberSyncManager(ctx context.Context, runtime *nodeRuntime, keyFile, certFile string) (*memberSyncManager, error) {
	if runtime != nil && runtime.memberSyncMgr != nil {
		return runtime.memberSyncMgr, nil
	}
	rawKey, err := pki.LoadPrivateKeyFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("member-sync: load node key: %w", err)
	}
	edPriv, ok := rawKey.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("member-sync: node key must be ed25519, got %T", rawKey)
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("member-sync: read cert file: %w", err)
	}

	caPool := x509.NewCertPool()
	for _, path := range runtime.caFiles {
		certs, err := pki.LoadCertificateFile(path)
		if err != nil {
			return nil, fmt.Errorf("member-sync: load ca file %s: %w", path, err)
		}
		for _, c := range certs {
			caPool.AddCert(c)
		}
	}
	_ = ctx

	gm := &memberSyncManager{
		runtime:         runtime,
		privKey:         edPriv,
		certPEM:         certPEM,
		caPool:          caPool,
		syncPeer:        nil,
		pushSummary:     nil,
		fetchRegistry:   nil,
		fetchConfig:     nil,
		syncQueue:       make(chan libp2ppeer.ID, 256),
		fetchTaskQueue:  make(chan memberFetchTask, 256),
		peerState:       make(map[libp2ppeer.ID]peerSummaryState),
		fetchTaskSeen:   make(map[string]struct{}),
		pendingReg:      make(map[string]pendingRegistryFetch),
		pendingCfg:      make(map[string]pendingConfigFetch),
		regCache:        make(map[string]SignedRegistryRecord),
		regSuperseded:   make(map[string][]supersededRegistryRecord),
		cfgCache:        make(map[string]*ConfigEnvelope),
		cfgPublishedSum: make(map[string][32]byte),
		cfgFileState:    make(map[string]configFileState),
		cfgLastTS:       make(map[string]int64),
	}
	if runtime != nil && runtime.memberSyncMgr == nil {
		runtime.memberSyncMgr = gm
	}
	return gm, nil
}

// start registers handlers and launches background goroutines. It returns
// immediately; all work runs in goroutines.
func (gm *memberSyncManager) start(ctx context.Context) {
	gm.startOnce.Do(func() {
		if gm.syncPeer == nil {
			gm.syncPeer = gm.syncStateWithPeer
		}
		if gm.pushSummary == nil {
			gm.pushSummary = gm.pushMemberSummary
		}
		if gm.fetchRegistry == nil {
			gm.fetchRegistry = gm.fetchRegistryFromPeer
		}
		if gm.fetchConfig == nil {
			gm.fetchConfig = gm.fetchConfigFromPeer
		}
		gm.runtime.host.SetStreamHandler(ProtoMemberSync, gm.handleMemberSyncStream)
		gm.runtime.host.SetStreamHandler(ProtoMemberSyncPush, gm.handleMemberSyncPushStream)
		gm.runtime.host.SetStreamHandler(ProtoRegistryFetch, gm.handleRegistryFetchStream)
		gm.runtime.host.SetStreamHandler(ProtoConfigFetch, gm.handleConfigFetchStream)
		gm.runtime.host.SetStreamHandler(ProtoCRLFetch, gm.handleCRLFetchStream)

		// On new connection: exchange summaries and fetch any missing objects.
		gm.runtime.host.Network().Notify(&network.NotifyBundle{
			ConnectedF: func(_ network.Network, conn network.Conn) {
				verifyResult, source, err := gm.runtime.verifyConnectedPeerIdentity(conn, conn.RemotePeer())
				if err != nil {
					gm.runtime.peerLogEntry(conn.RemotePeer()).WithError(err).Warn("member-sync: rejecting peer connection")
					_ = conn.Close()
					return
				}
				entry := gm.runtime.peerLogEntry(conn.RemotePeer()).WithFields(log.Fields{
					"peername":      verifyResult.Identity.PeerName,
					"groups":        verifyResult.Identity.Groups,
					"remote_addr":   conn.RemoteMultiaddr(),
					"local_addr":    conn.LocalMultiaddr(),
					"direction":     conn.Stat().Direction.String(),
					"transport":     conn.ConnState().Transport,
					"security":      conn.ConnState().Security,
					"muxer":         conn.ConnState().StreamMultiplexer,
					"verify_source": source,
				})
				if verifyResult.ChainVerified {
					entry = entry.WithField("chain_verified", true)
				}
				if verifyResult.CRLChecked {
					entry = entry.WithField("crl_checked", true)
				}
				entry.Debug("member-sync: new peer connection")
				gm.syncPeers(ctx, []libp2ppeer.ID{conn.RemotePeer()})
				go gm.announceSelf(ctx, true)
			},
			DisconnectedF: func(_ network.Network, conn network.Conn) {
				gm.clearPeerSummaryState(conn.RemotePeer())
			},
		})
		go gm.syncWorkerLoop(ctx)
		go gm.fetchTaskWorkerLoop(ctx)
		go gm.retryPendingFetchesLoop(ctx)
		gm.syncPeers(ctx, gm.runtime.host.Network().Peers())

		go gm.announceLoop(ctx)
		if gm.runtime.currentIdentity().HasRole("config-admin") {
			go gm.configPublishLoop(ctx)
		}
	})
}

func (gm *memberSyncManager) syncWorkerLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case peerID := <-gm.syncQueue:
			if err := gm.syncPeer(ctx, peerID); err != nil {
				gm.runtime.peerLogEntry(peerID).WithError(err).Debug("member-sync: request member summary failed")
			}
		}
	}
}

func (gm *memberSyncManager) retryPendingFetchesLoop(ctx context.Context) {
	ticker := time.NewTicker(pendingFetchRetryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			gm.retryPendingFetches(ctx, time.Now())
		}
	}
}

func (gm *memberSyncManager) retryPendingFetches(ctx context.Context, now time.Time) {
	for _, pending := range gm.duePendingRegistryFetches(now) {
		if !gm.needsRegistryFetch(pending.digest) {
			gm.clearPendingRegistryFetch(pending.peerID, pending.digest)
			continue
		}
		gm.enqueueRegistryFetch(pending.peerID, pending.digest)
	}
	for _, pending := range gm.duePendingConfigFetches(now) {
		if !gm.needsConfigFetch(pending.digest) {
			gm.clearPendingConfigFetch(pending.peerID, pending.digest)
			continue
		}
		gm.enqueueConfigFetch(pending.peerID, pending.digest)
	}
}

func (gm *memberSyncManager) fetchTaskWorkerLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case task := <-gm.fetchTaskQueue:
			gm.processFetchTask(ctx, task)
		}
	}
}

func (gm *memberSyncManager) processFetchTask(ctx context.Context, task memberFetchTask) {
	defer gm.finishFetchTask(task.key)
	now := time.Now()
	if task.registryDigest != nil {
		gm.processRegistryFetchTask(ctx, task.peerID, *task.registryDigest, now)
		return
	}
	if task.configDigest != nil {
		gm.processConfigFetchTask(ctx, task.peerID, *task.configDigest, now)
		return
	}
	if task.crlDigest != nil {
		gm.processCRLFetchTask(ctx, task.peerID, *task.crlDigest)
	}
}

func (gm *memberSyncManager) syncPeers(ctx context.Context, peerIDs []libp2ppeer.ID) {
	for _, peerID := range peerIDs {
		select {
		case gm.syncQueue <- peerID:
		default:
			gm.runtime.peerLogEntry(peerID).Debug("member-sync: sync queue full, dropping sync request")
		}
	}
}

func (gm *memberSyncManager) queueConnectedPeerSyncs(ctx context.Context) {
	if gm.runtime == nil || gm.runtime.host == nil {
		return
	}
	peerIDs := gm.runtime.host.Network().Peers()
	now := time.Now()
	toSync := make([]libp2ppeer.ID, 0, len(peerIDs))
	for _, peerID := range peerIDs {
		snapshot := gm.memberSummarySnapshotForPeer(peerID)
		summaryHash := memberSummaryHash(snapshot)
		state, ok := gm.peerStateForPeer(peerID)
		if !ok || now.After(state.expiresAt) {
			toSync = append(toSync, peerID)
			continue
		}
		if !state.hasLocal || state.localHash != summaryHash {
			peerID := peerID
			go func(snapshot MemberSummary, summaryHash [32]byte) {
				if err := gm.pushSummary(ctx, peerID, snapshot); err != nil {
					gm.runtime.peerLogEntry(peerID).WithError(err).Debug("member-sync: push member summary failed")
					return
				}
				gm.rememberLocalSummary(peerID, summaryHash, time.Now())
			}(snapshot, summaryHash)
		}
	}
	if len(toSync) > 0 {
		gm.syncPeers(ctx, toSync)
	}
}

func (gm *memberSyncManager) pushSummaries(ctx context.Context, peerIDs []libp2ppeer.ID, snapshot MemberSummary, summaryHash [32]byte) {
	if len(peerIDs) == 0 || gm.pushSummary == nil {
		return
	}
	for _, peerID := range peerIDs {
		peerID := peerID
		go func() {
			if err := gm.pushSummary(ctx, peerID, snapshot); err != nil {
				gm.runtime.peerLogEntry(peerID).WithError(err).Debug("member-sync: push member summary failed")
				return
			}
			gm.rememberLocalSummary(peerID, summaryHash, time.Now())
		}()
	}
}

func (gm *memberSyncManager) peerStateForPeer(peerID libp2ppeer.ID) (peerSummaryState, bool) {
	gm.peerStateMu.Lock()
	defer gm.peerStateMu.Unlock()
	state, ok := gm.peerState[peerID]
	return state, ok
}

func (gm *memberSyncManager) syncStateWithPeer(ctx context.Context, peerID libp2ppeer.ID) error {
	snapshot, err := gm.requestMemberSummary(ctx, peerID)
	if err != nil {
		return err
	}
	now := time.Now()
	remoteHash := memberSummaryHash(snapshot)
	if !gm.rememberRemoteSummary(peerID, remoteHash, now) {
		gm.reconcileMemberSummary(ctx, peerID, snapshot)
	}
	localSnapshot := gm.memberSummarySnapshotForPeer(peerID)
	localHash := memberSummaryHash(localSnapshot)
	if localHash == remoteHash {
		gm.rememberLocalSummary(peerID, localHash, now)
		return nil
	}
	if err := gm.pushMemberSummary(ctx, peerID, localSnapshot); err != nil {
		return err
	}
	gm.rememberLocalSummary(peerID, localHash, time.Now())
	return nil
}

func (gm *memberSyncManager) requestMemberSummary(ctx context.Context, peerID libp2ppeer.ID) (MemberSummary, error) {
	ctx2, cancel := context.WithTimeout(ctx, syncStreamTimeout)
	defer cancel()

	stream, err := gm.runtime.host.NewStream(ctx2, peerID, ProtoMemberSync)
	if err != nil {
		return MemberSummary{}, err
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(syncStreamTimeout))

	if err := json.NewEncoder(stream).Encode(MemberSyncRequest{PeerName: gm.runtime.currentIdentity().PeerName}); err != nil {
		return MemberSummary{}, err
	}
	var resp MemberSyncResponse
	if err := json.NewDecoder(stream).Decode(&resp); err != nil {
		return MemberSummary{}, err
	}
	return resp.Snapshot, nil
}

func (gm *memberSyncManager) pushMemberSummary(ctx context.Context, peerID libp2ppeer.ID, snapshot MemberSummary) error {
	ctx2, cancel := context.WithTimeout(ctx, syncStreamTimeout)
	defer cancel()

	stream, err := gm.runtime.host.NewStream(ctx2, peerID, ProtoMemberSyncPush)
	if err != nil {
		return err
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(syncStreamTimeout))
	return json.NewEncoder(stream).Encode(MemberSyncPush{PeerName: gm.runtime.currentIdentity().PeerName, Snapshot: snapshot})
}

func (gm *memberSyncManager) memberSummarySnapshot() MemberSummary {
	registry := gm.registryDigests()
	configs := gm.configDigests()
	sort.Slice(registry, func(i, j int) bool { return registry[i].PeerName < registry[j].PeerName })
	sort.Slice(configs, func(i, j int) bool {
		if configs[i].TargetPeerName == configs[j].TargetPeerName {
			return configs[i].IssuerPeerName < configs[j].IssuerPeerName
		}
		return configs[i].TargetPeerName < configs[j].TargetPeerName
	})
	return MemberSummary{Registry: registry, Configs: configs, CRLs: gm.crlDigests()}
}

func (gm *memberSyncManager) memberSummarySnapshotForPeer(peerID libp2ppeer.ID) MemberSummary {
	if gm == nil || gm.runtime == nil || gm.runtime.verifiedPeers == nil || peerID == "" {
		return gm.memberSummarySnapshot()
	}
	registry := gm.registryDigests()
	configs := gm.configDigestsForPeer(peerID)
	sort.Slice(registry, func(i, j int) bool { return registry[i].PeerName < registry[j].PeerName })
	sort.Slice(configs, func(i, j int) bool {
		if configs[i].TargetPeerName == configs[j].TargetPeerName {
			return configs[i].IssuerPeerName < configs[j].IssuerPeerName
		}
		return configs[i].TargetPeerName < configs[j].TargetPeerName
	})
	return MemberSummary{Registry: registry, Configs: configs, CRLs: gm.crlDigests()}
}

func memberSummaryHash(snapshot MemberSummary) [32]byte {
	b, _ := json.Marshal(snapshot)
	return sha256.Sum256(b)
}

func (gm *memberSyncManager) classifyPeerSummaryFanout(peerIDs []libp2ppeer.ID, localHash [32]byte, now time.Time) ([]libp2ppeer.ID, []libp2ppeer.ID) {
	gm.peerStateMu.Lock()
	defer gm.peerStateMu.Unlock()
	if gm.peerState == nil {
		gm.peerState = make(map[libp2ppeer.ID]peerSummaryState)
	}
	toSync := make([]libp2ppeer.ID, 0, len(peerIDs))
	toPush := make([]libp2ppeer.ID, 0, len(peerIDs))
	for _, peerID := range peerIDs {
		state, ok := gm.peerState[peerID]
		if !ok || now.After(state.expiresAt) {
			toSync = append(toSync, peerID)
			continue
		}
		if !state.hasLocal || state.localHash != localHash {
			toPush = append(toPush, peerID)
		}
	}
	return toSync, toPush
}

func (gm *memberSyncManager) rememberRemoteSummary(peerID libp2ppeer.ID, remoteHash [32]byte, now time.Time) bool {
	gm.peerStateMu.Lock()
	defer gm.peerStateMu.Unlock()
	if gm.peerState == nil {
		gm.peerState = make(map[libp2ppeer.ID]peerSummaryState)
	}
	state := gm.peerState[peerID]
	unchanged := state.hasRemote && state.remoteHash == remoteHash && now.Before(state.expiresAt)
	state.remoteHash = remoteHash
	state.hasRemote = true
	state.expiresAt = now.Add(peerSummaryCacheTTL)
	gm.peerState[peerID] = state
	return unchanged
}

func (gm *memberSyncManager) rememberLocalSummary(peerID libp2ppeer.ID, localHash [32]byte, now time.Time) {
	gm.peerStateMu.Lock()
	defer gm.peerStateMu.Unlock()
	if gm.peerState == nil {
		gm.peerState = make(map[libp2ppeer.ID]peerSummaryState)
	}
	state := gm.peerState[peerID]
	state.localHash = localHash
	state.hasLocal = true
	state.expiresAt = now.Add(peerSummaryCacheTTL)
	gm.peerState[peerID] = state
}

func (gm *memberSyncManager) clearPeerSummaryState(peerID libp2ppeer.ID) {
	gm.peerStateMu.Lock()
	defer gm.peerStateMu.Unlock()
	delete(gm.peerState, peerID)
}

func (gm *memberSyncManager) enqueueRegistryFetch(peerID libp2ppeer.ID, digest RegistryDigest) bool {
	task := memberFetchTask{key: pendingRegistryKey(peerID, digest), peerID: peerID, registryDigest: &digest}
	return gm.enqueueFetchTask(task)
}

func (gm *memberSyncManager) enqueueConfigFetch(peerID libp2ppeer.ID, digest ConfigDigest) bool {
	task := memberFetchTask{key: pendingConfigKey(peerID, digest), peerID: peerID, configDigest: &digest}
	return gm.enqueueFetchTask(task)
}

func (gm *memberSyncManager) enqueueFetchTask(task memberFetchTask) bool {
	if gm.fetchTaskQueue == nil {
		return false
	}
	gm.fetchTaskMu.Lock()
	if gm.fetchTaskSeen == nil {
		gm.fetchTaskSeen = make(map[string]struct{})
	}
	if _, ok := gm.fetchTaskSeen[task.key]; ok {
		gm.fetchTaskMu.Unlock()
		return false
	}
	gm.fetchTaskSeen[task.key] = struct{}{}
	gm.fetchTaskMu.Unlock()
	select {
	case gm.fetchTaskQueue <- task:
		return true
	default:
		gm.finishFetchTask(task.key)
		gm.runtime.peerLogEntry(task.peerID).WithField("task", task.key).Debug("member-sync: fetch task queue full, dropping task")
		return false
	}
}

func (gm *memberSyncManager) finishFetchTask(key string) {
	gm.fetchTaskMu.Lock()
	defer gm.fetchTaskMu.Unlock()
	delete(gm.fetchTaskSeen, key)
}

func pendingRegistryKey(peerID libp2ppeer.ID, digest RegistryDigest) string {
	return fmt.Sprintf("%s|%s", peerID, digest.PeerName)
}

func pendingConfigKey(peerID libp2ppeer.ID, digest ConfigDigest) string {
	return fmt.Sprintf("%s|%s|%s", peerID, digest.TargetPeerName, digest.IssuerPeerName)
}

func (gm *memberSyncManager) schedulePendingRegistryFetch(peerID libp2ppeer.ID, digest RegistryDigest, now time.Time) {
	gm.pendingMu.Lock()
	defer gm.pendingMu.Unlock()
	if gm.pendingReg == nil {
		gm.pendingReg = make(map[string]pendingRegistryFetch)
	}
	gm.pendingReg[pendingRegistryKey(peerID, digest)] = pendingRegistryFetch{
		peerID:      peerID,
		digest:      digest,
		nextAttempt: now.Add(pendingFetchRetryInterval),
	}
}

func (gm *memberSyncManager) clearPendingRegistryFetch(peerID libp2ppeer.ID, digest RegistryDigest) {
	gm.pendingMu.Lock()
	defer gm.pendingMu.Unlock()
	delete(gm.pendingReg, pendingRegistryKey(peerID, digest))
}

func (gm *memberSyncManager) schedulePendingConfigFetch(peerID libp2ppeer.ID, digest ConfigDigest, now time.Time) {
	gm.pendingMu.Lock()
	defer gm.pendingMu.Unlock()
	if gm.pendingCfg == nil {
		gm.pendingCfg = make(map[string]pendingConfigFetch)
	}
	gm.pendingCfg[pendingConfigKey(peerID, digest)] = pendingConfigFetch{
		peerID:      peerID,
		digest:      digest,
		nextAttempt: now.Add(pendingFetchRetryInterval),
	}
}

func (gm *memberSyncManager) clearPendingConfigFetch(peerID libp2ppeer.ID, digest ConfigDigest) {
	gm.pendingMu.Lock()
	defer gm.pendingMu.Unlock()
	delete(gm.pendingCfg, pendingConfigKey(peerID, digest))
}

func (gm *memberSyncManager) duePendingRegistryFetches(now time.Time) []pendingRegistryFetch {
	gm.pendingMu.Lock()
	defer gm.pendingMu.Unlock()
	due := make([]pendingRegistryFetch, 0, len(gm.pendingReg))
	for _, pending := range gm.pendingReg {
		if !pending.nextAttempt.After(now) {
			due = append(due, pending)
		}
	}
	return due
}

func (gm *memberSyncManager) duePendingConfigFetches(now time.Time) []pendingConfigFetch {
	gm.pendingMu.Lock()
	defer gm.pendingMu.Unlock()
	due := make([]pendingConfigFetch, 0, len(gm.pendingCfg))
	for _, pending := range gm.pendingCfg {
		if !pending.nextAttempt.After(now) {
			due = append(due, pending)
		}
	}
	return due
}

func (gm *memberSyncManager) processRegistryFetchTask(ctx context.Context, peerID libp2ppeer.ID, digest RegistryDigest, now time.Time) {
	if !gm.needsRegistryFetch(digest) {
		gm.clearPendingRegistryFetch(peerID, digest)
		return
	}
	rec, err := gm.fetchRegistry(ctx, peerID, digest)
	if err != nil {
		gm.runtime.peerLogEntry(peerID).WithError(err).WithField("registry_peername", digest.PeerName).Warn("member-sync: fetch registry record failed")
		gm.schedulePendingRegistryFetch(peerID, digest, now)
		return
	}
	if rec != nil {
		if gm.isSupersededRegistryRecord(rec.Record.PeerName, rec.Record) {
			gm.clearPendingRegistryFetch(peerID, digest)
			return
		}
		gm.processRegistryRecord(ctx, *rec)
		if gm.needsRegistryFetch(digest) && !registryRecordSatisfiesDigest(*rec, digest) {
			gm.clearPendingRegistryFetch(peerID, digest)
			return
		}
	}
	if gm.needsRegistryFetch(digest) {
		gm.schedulePendingRegistryFetch(peerID, digest, now)
		return
	}
	gm.clearPendingRegistryFetch(peerID, digest)
}

func registryRecordSatisfiesDigest(rec SignedRegistryRecord, digest RegistryDigest) bool {
	if rec.Record.PeerName != digest.PeerName {
		return false
	}
	if digest.Timestamp > 0 && rec.Record.Timestamp != digest.Timestamp {
		return false
	}
	if len(digest.Hash) == 0 {
		return true
	}
	sum, err := registryRecordContentHash(rec.Record)
	if err != nil {
		return false
	}
	return equalDigestHash(digest.Hash, sum[:])
}

func (gm *memberSyncManager) processConfigFetchTask(ctx context.Context, peerID libp2ppeer.ID, digest ConfigDigest, now time.Time) {
	if !gm.needsConfigFetch(digest) {
		gm.clearPendingConfigFetch(peerID, digest)
		return
	}
	env, err := gm.fetchConfig(ctx, peerID, digest)
	if err != nil {
		gm.runtime.peerLogEntry(peerID).WithError(err).WithFields(log.Fields{"target": digest.TargetPeerName, "issuer": digest.IssuerPeerName}).Warn("member-sync: fetch config envelope failed")
		gm.schedulePendingConfigFetch(peerID, digest, now)
		return
	}
	if env != nil {
		gm.processConfigEnvelope(ctx, env)
	}
	if gm.needsConfigFetch(digest) {
		gm.schedulePendingConfigFetch(peerID, digest, now)
		return
	}
	gm.clearPendingConfigFetch(peerID, digest)
}

func (gm *memberSyncManager) registryDigests() []RegistryDigest {
	gm.regMu.RLock()
	defer gm.regMu.RUnlock()
	digests := make([]RegistryDigest, 0, len(gm.regCache))
	for _, rec := range gm.regCache {
		digest, err := registryDigestFor(rec)
		if err != nil {
			log.WithError(err).WithField("peername", rec.Record.PeerName).Warn("member-sync: build registry digest failed")
			continue
		}
		digests = append(digests, digest)
	}
	return digests
}

func (gm *memberSyncManager) configDigests() []ConfigDigest {
	gm.cfgMu.RLock()
	defer gm.cfgMu.RUnlock()
	digests := make([]ConfigDigest, 0, len(gm.cfgCache))
	for _, env := range gm.cfgCache {
		digest, err := configDigestFor(env)
		if err != nil {
			log.WithError(err).WithField("target", env.TargetPeerName).Warn("member-sync: build config digest failed")
			continue
		}
		digests = append(digests, digest)
	}
	return digests
}

func (gm *memberSyncManager) configDigestsForPeer(peerID libp2ppeer.ID) []ConfigDigest {
	if gm == nil || gm.runtime == nil || gm.runtime.verifiedPeers == nil || peerID == "" {
		return gm.configDigests()
	}
	gm.cfgMu.RLock()
	defer gm.cfgMu.RUnlock()
	digests := make([]ConfigDigest, 0, len(gm.cfgCache))
	for _, env := range gm.cfgCache {
		if !gm.canPeerAccessConfig(peerID, env.TargetPeerName) {
			continue
		}
		digest, err := configDigestFor(env)
		if err != nil {
			log.WithError(err).WithField("target", env.TargetPeerName).Warn("member-sync: build config digest failed")
			continue
		}
		digests = append(digests, digest)
	}
	return digests
}

func registryDigestFor(rec SignedRegistryRecord) (RegistryDigest, error) {
	sum, err := registryRecordContentHash(rec.Record)
	if err != nil {
		return RegistryDigest{}, err
	}
	return RegistryDigest{PeerName: rec.Record.PeerName, Timestamp: rec.Record.Timestamp, Hash: append([]byte(nil), sum[:]...)}, nil
}

func configDigestFor(env *ConfigEnvelope) (ConfigDigest, error) {
	if env == nil {
		return ConfigDigest{}, fmt.Errorf("nil config envelope")
	}
	sum := sha256.Sum256(configEnvelopeSignable(*env))
	return ConfigDigest{
		TargetPeerName: env.TargetPeerName,
		IssuerPeerName: env.IssuerPeerName,
		Timestamp:      env.Timestamp,
		Hash:           append([]byte(nil), sum[:]...),
	}, nil
}

func (gm *memberSyncManager) reconcileMemberSummary(ctx context.Context, peerID libp2ppeer.ID, snapshot MemberSummary) {
	for _, digest := range snapshot.Registry {
		if !gm.needsRegistryFetch(digest) {
			gm.clearPendingRegistryFetch(peerID, digest)
			continue
		}
		if !gm.enqueueRegistryFetch(peerID, digest) {
			if gm.fetchTaskQueue == nil {
				gm.schedulePendingRegistryFetch(peerID, digest, time.Now())
			}
		}
	}
	for _, digest := range snapshot.Configs {
		if !gm.needsConfigFetch(digest) {
			gm.clearPendingConfigFetch(peerID, digest)
			continue
		}
		if !gm.enqueueConfigFetch(peerID, digest) {
			if gm.fetchTaskQueue == nil {
				gm.schedulePendingConfigFetch(peerID, digest, time.Now())
			}
		}
	}
	for _, digest := range snapshot.CRLs {
		if gm.needsCRLFetch(digest) {
			gm.enqueueCRLFetch(peerID, digest)
		}
	}
}

func (gm *memberSyncManager) rememberSupersededRegistry(peerName string, rec RegistryRecord) {
	if gm == nil || peerName == "" {
		return
	}
	sum, err := registryRecordContentHash(rec)
	if err != nil {
		return
	}
	entry := supersededRegistryRecord{timestamp: rec.Timestamp, hash: sum}
	gm.regSupersededMu.Lock()
	defer gm.regSupersededMu.Unlock()
	if gm.regSuperseded == nil {
		gm.regSuperseded = make(map[string][]supersededRegistryRecord)
	}
	for _, existing := range gm.regSuperseded[peerName] {
		if existing.timestamp == entry.timestamp && existing.hash == entry.hash {
			return
		}
	}
	gm.regSuperseded[peerName] = append(gm.regSuperseded[peerName], entry)
}

func (gm *memberSyncManager) isSupersededRegistry(peerName string, timestamp int64, hash []byte) bool {
	if gm == nil || peerName == "" || len(hash) == 0 {
		return false
	}
	gm.regSupersededMu.Lock()
	defer gm.regSupersededMu.Unlock()
	for _, entry := range gm.regSuperseded[peerName] {
		if entry.timestamp == timestamp && equalDigestHash(hash, entry.hash[:]) {
			return true
		}
	}
	return false
}

func (gm *memberSyncManager) isSupersededRegistryRecord(peerName string, rec RegistryRecord) bool {
	sum, err := registryRecordContentHash(rec)
	if err != nil {
		return false
	}
	return gm.isSupersededRegistry(peerName, rec.Timestamp, sum[:])
}

func (gm *memberSyncManager) isSupersededRegistryDigest(digest RegistryDigest) bool {
	return gm.isSupersededRegistry(digest.PeerName, digest.Timestamp, digest.Hash)
}

func certValidityOverlapStart(a, b *x509.Certificate) time.Time {
	if a.NotBefore.After(b.NotBefore) {
		return a.NotBefore
	}
	return b.NotBefore
}

func certValidityOverlapEnd(a, b *x509.Certificate) time.Time {
	if a.NotAfter.Before(b.NotAfter) {
		return a.NotAfter
	}
	return b.NotAfter
}

func certIssuerCandidates(cur *x509.Certificate, pemChain, localCAs []*x509.Certificate) []*x509.Certificate {
	if cur == nil {
		return nil
	}
	var out []*x509.Certificate
	for _, c := range pemChain {
		if c == nil {
			continue
		}
		if bytes.Equal(cur.RawIssuer, c.RawSubject) && cur.CheckSignatureFrom(c) == nil {
			out = append(out, c)
		}
	}
	for _, c := range localCAs {
		if c == nil {
			continue
		}
		if bytes.Equal(cur.RawIssuer, c.RawSubject) && cur.CheckSignatureFrom(c) == nil {
			out = append(out, c)
		}
	}
	return dedupeCertCandidates(out)
}

func dedupeCertCandidates(certs []*x509.Certificate) []*x509.Certificate {
	if len(certs) <= 1 {
		return certs
	}
	out := make([]*x509.Certificate, 0, len(certs))
	for _, c := range certs {
		if c == nil {
			continue
		}
		dup := false
		for _, prior := range out {
			if prior != nil && bytes.Equal(prior.Raw, c.Raw) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, c)
		}
	}
	return out
}

func certIsLocalTrustAnchor(c *x509.Certificate, localCAs []*x509.Certificate) bool {
	if c == nil {
		return false
	}
	for _, anchor := range localCAs {
		if anchor != nil && anchor.Equal(c) {
			return true
		}
	}
	return false
}

func certAlreadyInIssuerPath(c *x509.Certificate, path []*x509.Certificate) bool {
	if c == nil {
		return true
	}
	for _, p := range path {
		if p == nil {
			continue
		}
		if p.Equal(c) {
			return true
		}
	}
	return false
}

func buildCertIssuerPaths(leaf *x509.Certificate, pemChain, localCAs []*x509.Certificate) [][]*x509.Certificate {
	if leaf == nil {
		return nil
	}
	var paths [][]*x509.Certificate
	var walk func(cur *x509.Certificate, path []*x509.Certificate, depth int)
	walk = func(cur *x509.Certificate, path []*x509.Certificate, depth int) {
		if depth > len(pemChain)+len(localCAs)+2 {
			return
		}
		parents := certIssuerCandidates(cur, pemChain, localCAs)
		var next []*x509.Certificate
		for _, parent := range parents {
			if certAlreadyInIssuerPath(parent, path) {
				continue
			}
			next = append(next, parent)
		}
		if len(next) == 0 {
			if len(path) > 0 {
				paths = append(paths, append([]*x509.Certificate(nil), path...))
			}
			return
		}
		for _, parent := range next {
			newPath := append(path, parent)
			if certIsLocalTrustAnchor(parent, localCAs) {
				paths = append(paths, append([]*x509.Certificate(nil), newPath...))
			}
			walk(parent, newPath, depth+1)
		}
	}
	walk(leaf, nil, 0)
	return paths
}

func certVerifyTimesInOverlap(leaf *x509.Certificate, issuerPath []*x509.Certificate) []time.Time {
	if leaf == nil {
		return nil
	}
	start, end := leaf.NotBefore, leaf.NotAfter
	for _, ic := range issuerPath {
		if ic == nil {
			continue
		}
		overlapStart := certValidityOverlapStart(leaf, ic)
		overlapEnd := certValidityOverlapEnd(leaf, ic)
		if !overlapStart.Before(overlapEnd) {
			continue
		}
		if overlapStart.After(start) {
			start = overlapStart
		}
		if overlapEnd.Before(end) {
			end = overlapEnd
		}
	}
	if !start.Before(end) {
		return nil
	}
	now := time.Now()
	var out []time.Time
	if !now.Before(start) && !now.After(end) {
		out = append(out, now)
	}
	out = append(out,
		start.Add(time.Minute),
		end.Add(-time.Second),
		start.Add(end.Sub(start)/2),
	)
	return out
}

func certChainsToCA(leaf *x509.Certificate, roots *x509.CertPool, issuerPath []*x509.Certificate, localCAs []*x509.Certificate) bool {
	if leaf == nil || roots == nil {
		return false
	}
	intermediates := x509.NewCertPool()
	for _, c := range issuerPath {
		if certIsLocalTrustAnchor(c, localCAs) {
			continue
		}
		intermediates.AddCert(c)
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: intermediates}
	for _, verifyTime := range certVerifyTimesInOverlap(leaf, issuerPath) {
		if verifyTime.Before(leaf.NotBefore) || verifyTime.After(leaf.NotAfter) {
			continue
		}
		opts.CurrentTime = verifyTime
		if _, err := leaf.Verify(opts); err == nil {
			return true
		}
	}
	return false
}

func (gm *memberSyncManager) leafChainsToLocalCA(leaf *x509.Certificate, chain []*x509.Certificate) bool {
	if leaf == nil || gm == nil {
		return false
	}
	localCAs := gm.trustedCACandidates()
	for _, issuerPath := range buildCertIssuerPaths(leaf, chain, localCAs) {
		if certChainsToCA(leaf, gm.caPool, issuerPath, localCAs) {
			return true
		}
	}
	for _, parent := range localCAs {
		if !bytes.Equal(leaf.RawIssuer, parent.RawSubject) {
			continue
		}
		if err := leaf.CheckSignatureFrom(parent); err != nil {
			continue
		}
		if certChainsToCA(parent, gm.caPool, nil, localCAs) {
			return true
		}
	}
	return false
}

func (gm *memberSyncManager) trustedCACandidates() []*x509.Certificate {
	if gm == nil {
		return nil
	}
	var files []string
	if gm.runtime != nil {
		files = gm.runtime.caFiles
	}
	var out []*x509.Certificate
	for _, path := range files {
		certs, err := pki.LoadCertificateFile(path)
		if err != nil {
			continue
		}
		out = append(out, certs...)
	}
	return out
}

func (gm *memberSyncManager) registryPeerCertRevoked(peerName string) bool {
	if gm == nil || gm.runtime == nil || gm.runtime.revocations == nil {
		return false
	}
	gm.regMu.RLock()
	signed, ok := gm.regCache[peerName]
	gm.regMu.RUnlock()
	if !ok {
		return false
	}
	return gm.certPEMRevoked(signed.CertPEM)
}

// certPEMRevoked checks whether certPEM chains to the local CA and is listed
// on the runtime CRL. Revoked certificates are still parsed; parseTrustedCert
// must not be used here because it rejects revoked certs before inspection.
func (gm *memberSyncManager) certPEMRevoked(certPEM []byte) bool {
	if gm == nil || gm.runtime == nil || gm.runtime.revocations == nil {
		return false
	}
	certs, err := pki.ParseCertificates(certPEM)
	if err != nil || len(certs) == 0 {
		return false
	}
	chain := append([]*x509.Certificate(nil), certs[1:]...)
	if !gm.leafChainsToLocalCA(certs[0], chain) {
		return false
	}
	return gm.runtime.revocations.IsRevoked(certs[0])
}

func (gm *memberSyncManager) needsRegistryFetch(remote RegistryDigest) bool {
	if gm.isSupersededRegistryDigest(remote) {
		return false
	}
	gm.regMu.RLock()
	local, ok := gm.regCache[remote.PeerName]
	gm.regMu.RUnlock()
	if !ok {
		return true
	}
	now := time.Now()
	if remote.Timestamp > local.Record.Timestamp {
		return true
	}
	if registryCacheTimestampUnusable(local.Record.Timestamp, now) &&
		registryTimestampCacheAcceptable(remote.Timestamp, now) {
		if remote.Timestamp < local.Record.Timestamp {
			return true
		}
		if remote.Timestamp == local.Record.Timestamp {
			localDigest, err := registryDigestFor(local)
			if err == nil && equalDigestHash(remote.Hash, localDigest.Hash) {
				return false
			}
			return true
		}
	}
	if remote.Timestamp == local.Record.Timestamp {
		localDigest, err := registryDigestFor(local)
		if err == nil && len(remote.Hash) > 0 && len(localDigest.Hash) > 0 && !equalDigestHash(remote.Hash, localDigest.Hash) {
			log.WithField("peername", remote.PeerName).Warn("member-sync: registry digest hash mismatch at same version")
		}
	}
	return false
}

func (gm *memberSyncManager) needsConfigFetch(remote ConfigDigest) bool {
	gm.cfgMu.RLock()
	local, ok := gm.cfgCache[remote.TargetPeerName]
	gm.cfgMu.RUnlock()
	if !ok || local == nil || local.IssuerPeerName != remote.IssuerPeerName {
		return true
	}
	if remote.Timestamp > local.Timestamp {
		return true
	}
	if remote.Timestamp == local.Timestamp {
		localDigest, err := configDigestFor(local)
		if err == nil && len(remote.Hash) > 0 && len(localDigest.Hash) > 0 && !equalDigestHash(remote.Hash, localDigest.Hash) {
			log.WithFields(log.Fields{"target": remote.TargetPeerName, "issuer": remote.IssuerPeerName}).Warn("member-sync: config digest hash mismatch at same version")
		}
	}
	return false
}

func equalDigestHash(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// ─── announce ────────────────────────────────────────────────────────────────

func (gm *memberSyncManager) announceLoop(ctx context.Context) {
	gm.announceSelf(ctx, true)
	scanTicker := time.NewTicker(registryScanInterval)
	fallbackTicker := time.NewTicker(registryFallbackInterval)
	defer scanTicker.Stop()
	defer fallbackTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-scanTicker.C:
			gm.announceSelf(ctx, false)
		case <-fallbackTicker.C:
			gm.announceSelf(ctx, true)
		}
	}
}

func (gm *memberSyncManager) announceSelf(ctx context.Context, force bool) {
	_, x25519Pub, err := pki.DeriveX25519FromEd25519(gm.privKey)
	if err != nil {
		log.WithError(err).Error("member-sync: derive x25519 key for announce")
		return
	}
	host := gm.runtime.host
	gm.runtime.relayMu.RLock()
	allAddrs := gm.runtime.announcedAddrs(gm.runtime.relayAddrs)
	gm.runtime.relayMu.RUnlock()
	addrs, _ := addrInfoStrings(host.ID(), allAddrs)
	rec := RegistryRecord{
		PeerName:  gm.runtime.currentIdentity().PeerName,
		PeerID:    host.ID().String(),
		Addrs:     addrs,
		X25519Pub: x25519Pub[:],
		Timestamp: gm.nextRegistryTimestamp(time.Now()),
	}
	recBytes, err := json.Marshal(rec)
	if err != nil {
		log.WithError(err).Error("member-sync: marshal own registry record")
		return
	}
	sig := ed25519.Sign(gm.privKey, recBytes)
	signed := SignedRegistryRecord{
		Record:    rec,
		CertPEM:   gm.localCertPEM(),
		Signature: sig,
	}
	if err := gm.publishOwnRegistryRecord(ctx, signed, force); err != nil {
		log.WithError(err).Warn("member-sync: store registry record failed")
	}
}

func (gm *memberSyncManager) TriggerAnnounce(ctx context.Context, force bool) {
	if gm == nil {
		return
	}
	go gm.announceSelf(ctx, force)
}

func (gm *memberSyncManager) nextRegistryTimestamp(now time.Time) int64 {
	gm.regPublishMu.Lock()
	defer gm.regPublishMu.Unlock()
	ts := now.Unix()
	if ts <= gm.regLastTS {
		ts = gm.regLastTS + 1
	}
	gm.regLastTS = ts
	return ts
}

func (gm *memberSyncManager) nextConfigTimestamp(targetPeerName string, now time.Time) int64 {
	gm.cfgPublishMu.Lock()
	defer gm.cfgPublishMu.Unlock()
	if gm.cfgLastTS == nil {
		gm.cfgLastTS = make(map[string]int64)
	}
	ts := now.Unix()
	if prev := gm.cfgLastTS[targetPeerName]; ts <= prev {
		ts = prev + 1
	}
	gm.cfgLastTS[targetPeerName] = ts
	return ts
}

func (gm *memberSyncManager) publishOwnRegistryRecord(ctx context.Context, signed SignedRegistryRecord, force bool) error {
	sum, err := registryRecordContentHash(signed.Record)
	if err != nil {
		return fmt.Errorf("hash own registry record: %w", err)
	}

	addrsChanged := true
	gm.regPublishMu.Lock()
	if !force && gm.regPublishedSum == sum {
		gm.regPublishMu.Unlock()
		return nil
	}
	gm.regPublishMu.Unlock()

	gm.regPublishMu.Lock()
	gm.regPublishedSum = sum
	gm.regPublishMu.Unlock()

	now := time.Now()
	if gm.runtime != nil && gm.runtime.registry != nil {
		if prior, ok := gm.runtime.registry.get(signed.Record.PeerName); ok {
			addrsChanged = !equalStringSlices(prior.Addrs, signed.Record.Addrs)
		}
	}
	// Cache our own record so it is included in summaries and fetch responses.
	gm.regMu.Lock()
	gm.regCache[signed.Record.PeerName] = signed
	gm.regMu.Unlock()
	if gm.runtime != nil && gm.runtime.registry != nil {
		localID := gm.runtime.currentIdentity()
		gm.runtime.registry.upsert(registryRecord{
			PeerName:  signed.Record.PeerName,
			Groups:    localID.Groups,
			PeerID:    signed.Record.PeerID,
			Addrs:     append([]string(nil), signed.Record.Addrs...),
			ExpiresAt: now.Add(registryRecordTTL),
			SeenAt:    registrySeenAtFromAnnouncement(signed.Record.Timestamp, now, false, true),
		})
	}
	if addrsChanged && gm.runtime != nil && gm.runtime.proxyMgr != nil {
		gm.runtime.proxyMgr.RefreshVPNExcludes()
	}
	gm.queueConnectedPeerSyncs(ctx)
	return nil
}

func registryRecordContentHash(rec RegistryRecord) ([32]byte, error) {
	content := struct {
		PeerName  string   `json:"peername"`
		PeerID    string   `json:"peerid"`
		Addrs     []string `json:"addrs"`
		X25519Pub []byte   `json:"x25519_pub"`
	}{
		PeerName:  rec.PeerName,
		PeerID:    rec.PeerID,
		Addrs:     rec.Addrs,
		X25519Pub: rec.X25519Pub,
	}
	b, err := json.Marshal(content)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

func (gm *memberSyncManager) configPublishLoop(ctx context.Context) {
	if err := gm.publishAllKnownConfigs(ctx); err != nil {
		log.WithError(err).Warn("member-sync: initial config publish failed")
	}
	scanTicker := time.NewTicker(configScanInterval)
	fallbackTicker := time.NewTicker(configFallbackInterval)
	defer scanTicker.Stop()
	defer fallbackTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-scanTicker.C:
			if err := gm.publishChangedConfigs(ctx); err != nil {
				log.WithError(err).Warn("member-sync: config change publish failed")
			}
		case <-fallbackTicker.C:
			if err := gm.publishAllKnownConfigs(ctx); err != nil {
				log.WithError(err).Warn("member-sync: config fallback publish failed")
			}
		}
	}
}

func (gm *memberSyncManager) allKnownConfigTargets() []string {
	targetSet := make(map[string]struct{})
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name != "" {
			targetSet[name] = struct{}{}
		}
	}
	if gm.runtime != nil {
		add(gm.runtime.currentIdentity().PeerName)
		if cfgDir := gm.runtime.cfg.P2P.ConfigDir; cfgDir != "" {
			if entries, err := os.ReadDir(cfgDir); err == nil {
				for _, entry := range entries {
					if entry.IsDir() || filepath.Ext(entry.Name()) != ".yml" || entry.Name() == aclFileName {
						continue
					}
					add(strings.TrimSuffix(entry.Name(), ".yml"))
				}
			}
		}
		if gm.runtime.host != nil && gm.runtime.verifiedPeers != nil {
			for _, pid := range gm.runtime.host.Network().Peers() {
				if id, ok := gm.runtime.verifiedPeers.VerifiedIdentity(pid); ok {
					add(id.PeerName)
				}
			}
		}
	}
	gm.regMu.RLock()
	for targetPeerName := range gm.regCache {
		add(targetPeerName)
	}
	gm.regMu.RUnlock()

	targets := make([]string, 0, len(targetSet))
	for targetPeerName := range targetSet {
		targets = append(targets, targetPeerName)
	}
	sort.Strings(targets)
	return targets
}

func (gm *memberSyncManager) publishAllKnownConfigs(ctx context.Context) error {
	localID := gm.runtime.currentIdentity()
	if !localID.HasRole("config-admin") {
		return fmt.Errorf("member-sync: peer %q lacks config-admin role", localID.PeerName)
	}
	targets := gm.allKnownConfigTargets()

	var publishErr error
	for _, targetPeerName := range targets {
		if err := gm.publishTargetConfigIfChanged(ctx, targetPeerName); err != nil {
			if errors.Is(err, errTargetNotInRegistry) {
				log.WithError(err).WithField("target", targetPeerName).Debug("member-sync: skipping unannounced target during bulk config publish")
				continue
			}
			log.WithError(err).WithField("target", targetPeerName).Warn("member-sync: publish target config failed")
			if publishErr == nil {
				publishErr = err
			}
		}
	}
	return publishErr
}

func (gm *memberSyncManager) publishChangedConfigs(ctx context.Context) error {
	targets, err := gm.changedConfigTargets()
	if err != nil {
		return err
	}
	var publishErr error
	for _, targetPeerName := range targets {
		if err := gm.publishTargetConfigIfChanged(ctx, targetPeerName); err != nil {
			if errors.Is(err, errTargetNotInRegistry) {
				log.WithError(err).WithField("target", targetPeerName).Debug("member-sync: skipping unannounced target during changed config publish")
				continue
			}
			log.WithError(err).WithField("target", targetPeerName).Warn("member-sync: publish changed target config failed")
			if publishErr == nil {
				publishErr = err
			}
		}
	}
	return publishErr
}

func (gm *memberSyncManager) changedConfigTargets() ([]string, error) {
	configDir := gm.runtime.cfg.P2P.ConfigDir
	if configDir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(configDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read config dir %q: %w", configDir, err)
		}
		entries = nil
	}
	current := make(map[string]configFileState)
	var (
		curHasACL   bool
		curACLState configFileState
	)
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yml" {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("stat config file %q: %w", entry.Name(), err)
		}
		if entry.Name() == aclFileName {
			curHasACL = true
			curACLState = configFileState{modTime: info.ModTime(), size: info.Size()}
			continue
		}
		targetPeerName := entry.Name()[:len(entry.Name())-len(".yml")]
		current[targetPeerName] = configFileState{modTime: info.ModTime(), size: info.Size()}
	}

	gm.cfgPublishMu.Lock()
	previous := gm.cfgFileState
	gm.cfgFileState = current
	aclChanged := curHasACL != gm.hasACLFile || (curHasACL && curACLState != gm.aclFileState)
	gm.hasACLFile = curHasACL
	gm.aclFileState = curACLState
	gm.cfgPublishMu.Unlock()

	changedSet := make(map[string]struct{})
	if aclChanged {
		for _, targetPeerName := range gm.allKnownConfigTargets() {
			changedSet[targetPeerName] = struct{}{}
		}
	}
	for targetPeerName, state := range current {
		if prev, ok := previous[targetPeerName]; !ok || prev != state {
			changedSet[targetPeerName] = struct{}{}
		}
	}
	for targetPeerName := range previous {
		if _, ok := current[targetPeerName]; !ok {
			changedSet[targetPeerName] = struct{}{}
		}
	}
	if len(changedSet) == 0 {
		return nil, nil
	}
	targets := make([]string, 0, len(changedSet))
	for targetPeerName := range changedSet {
		targets = append(targets, targetPeerName)
	}
	sort.Strings(targets)
	return targets, nil
}

func (gm *memberSyncManager) lockTargetPublish(targetPeerName string) func() {
	gm.targetPublishMu.Lock()
	if gm.targetPublishLocks == nil {
		gm.targetPublishLocks = make(map[string]*sync.Mutex)
	}
	mu := gm.targetPublishLocks[targetPeerName]
	if mu == nil {
		mu = &sync.Mutex{}
		gm.targetPublishLocks[targetPeerName] = mu
	}
	gm.targetPublishMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

func (gm *memberSyncManager) publishTargetConfigIfChanged(ctx context.Context, targetPeerName string) error {
	if targetPeerName == "" {
		return nil
	}
	unlock := gm.lockTargetPublish(targetPeerName)
	defer unlock()

	supplement, err := gm.runtime.buildConfigSupplement(targetPeerName)
	if err != nil {
		return err
	}
	configYAML, err := yaml.Marshal(supplement)
	if err != nil {
		return fmt.Errorf("marshal config for %q: %w", targetPeerName, err)
	}
	sum := sha256.Sum256(configYAML)

	gm.cfgPublishMu.Lock()
	if prev, ok := gm.cfgPublishedSum[targetPeerName]; ok && prev == sum {
		gm.cfgPublishMu.Unlock()
		return nil
	}
	gm.cfgPublishMu.Unlock()

	if targetPeerName == gm.runtime.currentIdentity().PeerName {
		var remote config.Config
		if err := yaml.Unmarshal(configYAML, &remote); err != nil {
			return fmt.Errorf("parse self config for %q: %w", targetPeerName, err)
		}
		if err := remote.P2P.ACL.Validate(); err != nil {
			return fmt.Errorf("invalid self acl config for %q: %w", targetPeerName, err)
		}
		merged := configmerge.Merge(gm.runtime.cfg, &remote)
		gm.runtime.applyMergedConfig(ctx, merged, "config-dir:self")
	} else {
		if err := gm.PublishConfig(ctx, targetPeerName, configYAML); err != nil {
			return err
		}
	}

	gm.cfgPublishMu.Lock()
	if gm.cfgPublishedSum == nil {
		gm.cfgPublishedSum = make(map[string][32]byte)
	}
	gm.cfgPublishedSum[targetPeerName] = sum
	gm.cfgPublishMu.Unlock()
	return nil
}

// ─── registry ────────────────────────────────────────────────────────────────

func (gm *memberSyncManager) processRegistryRecord(ctx context.Context, rec SignedRegistryRecord) {
	gm.processRegistryRecordAt(ctx, rec, time.Now())
}

func (gm *memberSyncManager) processRegistryRecordAt(ctx context.Context, rec SignedRegistryRecord, now time.Time) {
	if err := gm.verifyRegistryRecord(&rec); err != nil {
		log.WithError(err).Debug("member-sync: registry record rejected")
		return
	}
	if !registryTimestampCacheAcceptable(rec.Record.Timestamp, now) {
		log.WithFields(log.Fields{
			"peername":  rec.Record.PeerName,
			"timestamp": rec.Record.Timestamp,
		}).Debug("member-sync: registry record rejected: timestamp out of acceptable range")
		return
	}
	if gm.isSupersededRegistryRecord(rec.Record.PeerName, rec.Record) {
		return
	}
	gm.regMu.Lock()
	existing, ok := gm.regCache[rec.Record.PeerName]
	if ok && rec.Record.Timestamp == existing.Record.Timestamp {
		newSum, errNew := registryRecordContentHash(rec.Record)
		oldSum, errOld := registryRecordContentHash(existing.Record)
		if errNew == nil && errOld == nil && newSum == oldSum {
			gm.regMu.Unlock()
			return
		}
	}
	replacedUnusableFuture := false
	if ok && rec.Record.Timestamp <= existing.Record.Timestamp {
		if !registryCacheTimestampUnusable(existing.Record.Timestamp, now) {
			gm.regMu.Unlock()
			return // not newer
		}
		replacedUnusableFuture = true
	} else if ok && rec.Record.Timestamp > existing.Record.Timestamp &&
		registryCacheTimestampUnusable(existing.Record.Timestamp, now) {
		replacedUnusableFuture = true
	}
	if replacedUnusableFuture {
		gm.rememberSupersededRegistry(rec.Record.PeerName, existing.Record)
	}
	isNew := !ok
	newerThanCached := !ok || rec.Record.Timestamp > existing.Record.Timestamp
	addrsChanged := true
	if gm.runtime != nil && gm.runtime.registry != nil {
		if prior, priorOK := gm.runtime.registry.get(rec.Record.PeerName); priorOK {
			addrsChanged = !equalStringSlices(prior.Addrs, rec.Record.Addrs)
		}
	}
	gm.regCache[rec.Record.PeerName] = rec

	seenAt := registrySeenAtFromAnnouncement(rec.Record.Timestamp, now, isNew, newerThanCached)

	// Propagate to the existing center registry so resolve queries benefit.
	gm.runtime.registry.upsert(registryRecord{
		PeerName:  rec.Record.PeerName,
		PeerID:    rec.Record.PeerID,
		Addrs:     append([]string(nil), rec.Record.Addrs...),
		ExpiresAt: now.Add(registryRecordTTL),
		SeenAt:    seenAt,
	})
	gm.regMu.Unlock()
	if gm.runtime.paths != nil {
		gm.runtime.paths.registryChanged(rec.Record.PeerName)
	}
	signedAt := registryAnnouncementPresenceTime(rec.Record.Timestamp, now)
	if !seenAt.IsZero() && !signedAt.IsZero() {
		gm.runtime.notifyRegistryPresence(rec.Record.PeerName, seenAt, signedAt)
	}
	log.WithFields(log.Fields{
		"peername":  rec.Record.PeerName,
		"timestamp": rec.Record.Timestamp,
	}).Debug("member-sync: registry record updated")

	if addrsChanged && gm.runtime != nil && gm.runtime.proxyMgr != nil {
		gm.runtime.proxyMgr.RefreshVPNExcludes()
	}

	// config-admin: immediately push config to newly-seen peers so they do not
	// have to wait for the next configPublishLoop tick (up to 30 s).
	localID := gm.runtime.currentIdentity()
	if isNew &&
		localID.HasRole("config-admin") &&
		rec.Record.PeerName != localID.PeerName {
		targetName := rec.Record.PeerName
		go func() {
			if err := gm.publishTargetConfigIfChanged(ctx, targetName); err != nil {
				log.WithError(err).WithField("target", targetName).Warn("member-sync: push config for new peer failed")
				return
			}
			log.WithField("target", targetName).Debug("member-sync: config pushed to new peer")
		}()
	}
	gm.queueConnectedPeerSyncs(ctx)
}

func (gm *memberSyncManager) verifyRegistryRecord(rec *SignedRegistryRecord) error {
	cert, err := gm.parseTrustedCert(rec.CertPEM)
	if err != nil {
		return fmt.Errorf("cert not trusted: %w", err)
	}
	identity := pki.ExtractIdentity(cert)
	if identity.PeerName != rec.Record.PeerName {
		return fmt.Errorf("cert peername %q != record peername %q", identity.PeerName, rec.Record.PeerName)
	}
	if identity.PeerID != "" && identity.PeerID != rec.Record.PeerID {
		return fmt.Errorf("cert peerid %q != record peerid %q", identity.PeerID, rec.Record.PeerID)
	}
	edPub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("cert public key is not ed25519")
	}
	recBytes, err := json.Marshal(rec.Record)
	if err != nil {
		return fmt.Errorf("marshal record for sig verify: %w", err)
	}
	if !ed25519.Verify(edPub, recBytes, rec.Signature) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

// ─── config ──────────────────────────────────────────────────────────────────

func (gm *memberSyncManager) processConfigEnvelope(ctx context.Context, env *ConfigEnvelope) {
	if err := gm.verifyEnvelopeSignature(env.IssuerCertPEM, configEnvelopeSignable(*env), env.Signature); err != nil {
		log.WithError(err).Debug("member-sync: config envelope rejected")
		return
	}
	// Cache per target for relay — every node stores configs for all targets.
	gm.cfgMu.Lock()
	existing, ok := gm.cfgCache[env.TargetPeerName]
	updated := !ok || env.Timestamp > existing.Timestamp
	if updated {
		gm.cfgCache[env.TargetPeerName] = env
	}
	gm.cfgMu.Unlock()
	if updated {
		gm.queueConnectedPeerSyncs(ctx)
	}

	// Apply only when this node is the intended target AND the issuer matches
	// the configured config_sync_peer.
	syncPeer := gm.runtime.cfg.P2P.ConfigSyncPeer
	if env.TargetPeerName != gm.runtime.currentIdentity().PeerName {
		return
	}
	if syncPeer == "" {
		log.WithField("target", env.TargetPeerName).Warn("member-sync: skipping config envelope because config_sync_peer is empty")
		return
	}
	if env.IssuerPeerName != syncPeer {
		log.WithFields(log.Fields{
			"issuer":          env.IssuerPeerName,
			"expected_issuer": syncPeer,
			"target":          env.TargetPeerName,
		}).Warn("member-sync: skipping config envelope because issuer does not match config_sync_peer")
		return
	}
	gm.applyConfigEnvelope(ctx, env)
}

func (gm *memberSyncManager) applyConfigEnvelope(ctx context.Context, env *ConfigEnvelope) {
	plaintext, err := pki.ECIESDecrypt(gm.privKey, env.EncryptedBlob)
	if err != nil {
		log.WithError(err).Warn("member-sync: decrypt config envelope failed")
		return
	}
	var remote config.Config
	if err := yaml.Unmarshal(plaintext, &remote); err != nil {
		log.WithError(err).Warn("member-sync: parse decrypted config failed")
		return
	}
	if err := remote.P2P.ACL.Validate(); err != nil {
		log.WithError(err).WithFields(log.Fields{
			"issuer": env.IssuerPeerName,
			"target": env.TargetPeerName,
		}).Warn("member-sync: rejecting config envelope with invalid acl")
		return
	}
	merged := configmerge.Merge(gm.runtime.cfg, &remote)
	gm.runtime.applyMergedConfig(ctx, merged, "member-sync:"+env.IssuerPeerName)
	log.WithFields(log.Fields{
		"issuer":                env.IssuerPeerName,
		"target":                env.TargetPeerName,
		"remote_resource_count": len(remote.Resources),
		"remote_ftun_count":     len(remote.Ftun),
		"merged_resource_count": len(merged.Resources),
		"merged_ftun_count":     len(merged.Ftun),
		"merged_socks5":         merged.Socks5.Enabled,
		"merged_http_proxy":     merged.Http.Enabled,
		"merged_sni_proxy":      merged.Sni.Enabled,
	}).Info("member-sync: config envelope applied")
}

// ─── member-sync streams ─────────────────────────────────────────────────────

func (gm *memberSyncManager) handleMemberSyncStream(stream network.Stream) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(syncStreamTimeout))
	if err := gm.authorizeStreamPeer(stream); err != nil {
		log.WithError(err).Debug("member-sync: reject member sync request")
		return
	}

	var req MemberSyncRequest
	if err := json.NewDecoder(stream).Decode(&req); err != nil {
		log.WithError(err).Debug("member-sync: decode member sync request failed")
		return
	}
	resp := MemberSyncResponse{Snapshot: gm.memberSummarySnapshotForPeer(stream.Conn().RemotePeer())}
	if err := json.NewEncoder(stream).Encode(resp); err != nil {
		log.WithError(err).Debug("member-sync: encode member sync response failed")
		return
	}
	gm.rememberLocalSummary(stream.Conn().RemotePeer(), memberSummaryHash(resp.Snapshot), time.Now())
}

func (gm *memberSyncManager) handleMemberSyncPushStream(stream network.Stream) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(syncStreamTimeout))
	if err := gm.authorizeStreamPeer(stream); err != nil {
		log.WithError(err).Debug("member-sync: reject member sync push")
		return
	}

	var push MemberSyncPush
	if err := json.NewDecoder(stream).Decode(&push); err != nil {
		log.WithError(err).Debug("member-sync: decode member sync push failed")
		return
	}
	peerID := stream.Conn().RemotePeer()
	now := time.Now()
	remoteHash := memberSummaryHash(push.Snapshot)
	if gm.rememberRemoteSummary(peerID, remoteHash, now) {
		if memberSummaryHash(gm.memberSummarySnapshotForPeer(peerID)) == remoteHash {
			gm.rememberLocalSummary(peerID, remoteHash, now)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), syncStreamTimeout)
	defer cancel()
	gm.reconcileMemberSummary(ctx, peerID, push.Snapshot)
	localHash := memberSummaryHash(gm.memberSummarySnapshotForPeer(peerID))
	if localHash == remoteHash {
		gm.rememberLocalSummary(peerID, localHash, time.Now())
	}
}

func (gm *memberSyncManager) handleRegistryFetchStream(stream network.Stream) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(syncStreamTimeout))
	if err := gm.authorizeStreamPeer(stream); err != nil {
		log.WithError(err).Debug("member-sync: reject registry fetch")
		return
	}

	var req RegistryFetchRequest
	if err := json.NewDecoder(stream).Decode(&req); err != nil {
		log.WithError(err).Debug("member-sync: decode registry fetch request failed")
		return
	}
	gm.regMu.RLock()
	rec, ok := gm.regCache[req.PeerName]
	gm.regMu.RUnlock()
	resp := RegistryFetchResponse{Found: ok && rec.Record.Timestamp > req.MinTimestamp}
	if resp.Found {
		copyRec := rec
		resp.Record = &copyRec
	}
	if err := json.NewEncoder(stream).Encode(resp); err != nil {
		log.WithError(err).Debug("member-sync: encode registry fetch response failed")
	}
}

func (gm *memberSyncManager) handleConfigFetchStream(stream network.Stream) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(syncStreamTimeout))
	if err := gm.authorizeStreamPeer(stream); err != nil {
		log.WithError(err).Debug("member-sync: reject config fetch")
		return
	}

	var req ConfigFetchRequest
	if err := json.NewDecoder(stream).Decode(&req); err != nil {
		log.WithError(err).Debug("member-sync: decode config fetch request failed")
		return
	}
	if !gm.canPeerAccessConfig(stream.Conn().RemotePeer(), req.TargetPeerName) {
		if err := json.NewEncoder(stream).Encode(ConfigFetchResponse{}); err != nil {
			log.WithError(err).Debug("member-sync: encode config fetch response failed")
		}
		return
	}
	gm.cfgMu.RLock()
	env, ok := gm.cfgCache[req.TargetPeerName]
	gm.cfgMu.RUnlock()
	resp := ConfigFetchResponse{Found: ok && env != nil && env.IssuerPeerName == req.IssuerPeerName && env.Timestamp > req.MinTimestamp}
	if resp.Found {
		copyEnv := *env
		resp.Envelope = &copyEnv
	}
	if err := json.NewEncoder(stream).Encode(resp); err != nil {
		log.WithError(err).Debug("member-sync: encode config fetch response failed")
	}
}

func (gm *memberSyncManager) fetchRegistryFromPeer(ctx context.Context, peerID libp2ppeer.ID, digest RegistryDigest) (*SignedRegistryRecord, error) {
	ctx2, cancel := context.WithTimeout(ctx, syncStreamTimeout)
	defer cancel()

	stream, err := gm.runtime.host.NewStream(ctx2, peerID, ProtoRegistryFetch)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(syncStreamTimeout))

	minTimestamp := int64(0)
	if digest.Timestamp > 0 {
		minTimestamp = digest.Timestamp - 1
	} else {
		now := time.Now()
		gm.regMu.RLock()
		if local, ok := gm.regCache[digest.PeerName]; ok {
			if !registryCacheTimestampUnusable(local.Record.Timestamp, now) {
				minTimestamp = local.Record.Timestamp
			}
		}
		gm.regMu.RUnlock()
	}

	req := RegistryFetchRequest{PeerName: digest.PeerName, MinTimestamp: minTimestamp}
	if err := json.NewEncoder(stream).Encode(req); err != nil {
		return nil, err
	}
	var resp RegistryFetchResponse
	if err := json.NewDecoder(stream).Decode(&resp); err != nil {
		return nil, err
	}
	if !resp.Found || resp.Record == nil {
		return nil, nil
	}
	return resp.Record, nil
}

func (gm *memberSyncManager) fetchConfigFromPeer(ctx context.Context, peerID libp2ppeer.ID, digest ConfigDigest) (*ConfigEnvelope, error) {
	ctx2, cancel := context.WithTimeout(ctx, syncStreamTimeout)
	defer cancel()

	stream, err := gm.runtime.host.NewStream(ctx2, peerID, ProtoConfigFetch)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(syncStreamTimeout))

	minTimestamp := int64(0)
	gm.cfgMu.RLock()
	if local, ok := gm.cfgCache[digest.TargetPeerName]; ok && local != nil && local.IssuerPeerName == digest.IssuerPeerName {
		minTimestamp = local.Timestamp
	}
	gm.cfgMu.RUnlock()

	req := ConfigFetchRequest{TargetPeerName: digest.TargetPeerName, IssuerPeerName: digest.IssuerPeerName, MinTimestamp: minTimestamp}
	if err := json.NewEncoder(stream).Encode(req); err != nil {
		return nil, err
	}
	var resp ConfigFetchResponse
	if err := json.NewDecoder(stream).Decode(&resp); err != nil {
		return nil, err
	}
	if !resp.Found || resp.Envelope == nil {
		return nil, nil
	}
	return resp.Envelope, nil
}

func (gm *memberSyncManager) authorizeConnPeer(conn network.Conn) error {
	if gm == nil || gm.runtime == nil {
		return fmt.Errorf("member-sync runtime not initialized")
	}
	_, _, err := gm.runtime.verifyConnectedPeerIdentity(conn, conn.RemotePeer())
	return err
}

func (gm *memberSyncManager) authorizeStreamPeer(stream network.Stream) error {
	if gm == nil || gm.runtime == nil {
		return fmt.Errorf("member-sync runtime not initialized")
	}
	return gm.runtime.authorizeControlStream(stream)
}

// ─── helpers ─────────────────────────────────────────────────────────────────

func (gm *memberSyncManager) canPeerAccessConfig(peerID libp2ppeer.ID, targetPeerName string) bool {
	if gm == nil || gm.runtime == nil || gm.runtime.verifiedPeers == nil || peerID == "" || targetPeerName == "" {
		return false
	}
	requesterIdentity, ok := gm.runtime.verifiedPeers.VerifiedIdentity(peerID)
	if !ok {
		return false
	}
	if strings.EqualFold(requesterIdentity.PeerName, targetPeerName) {
		return true
	}
	if requesterIdentity.HasRole("config-admin") {
		return true
	}
	targetIdentity, ok := gm.identityForPeerName(targetPeerName)
	if !ok {
		return false
	}
	return gm.runtime.currentACL().AllowInboundConn(aclPeerFromIdentity(requesterIdentity), aclPeerFromIdentity(targetIdentity))
}

func (gm *memberSyncManager) identityForPeerName(peerName string) (pki.Identity, bool) {
	if gm == nil || gm.runtime == nil || peerName == "" {
		return pki.Identity{}, false
	}
	if localID := gm.runtime.currentIdentity(); localID.PeerName == peerName {
		return localID, true
	}
	gm.regMu.RLock()
	rec, ok := gm.regCache[peerName]
	gm.regMu.RUnlock()
	if !ok || len(rec.CertPEM) == 0 {
		return pki.Identity{}, false
	}
	cert, err := gm.parseTrustedCert(rec.CertPEM)
	if err != nil {
		return pki.Identity{}, false
	}
	identity := pki.ExtractIdentity(cert)
	if identity.PeerName != peerName {
		return pki.Identity{}, false
	}
	return identity, true
}

// parseTrustedCert parses certPEM and verifies it against the local CA pool.
func (gm *memberSyncManager) parseTrustedCert(certPEM []byte) (*x509.Certificate, error) {
	certs, err := pki.ParseCertificates(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse cert: %w", err)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("empty cert PEM")
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         gm.caPool,
		Intermediates: intermediates,
	}); err != nil {
		return nil, fmt.Errorf("cert not trusted: %w", err)
	}
	if gm.runtime != nil && gm.runtime.revocations.IsRevoked(certs[0]) {
		return nil, fmt.Errorf("cert %s revoked", certs[0].SerialNumber)
	}
	return certs[0], nil
}

// localCertPEM returns the current (possibly renewed) node certificate.
func (gm *memberSyncManager) localCertPEM() []byte {
	if gm.runtime != nil && gm.runtime.localCerts != nil {
		return gm.runtime.localCerts.CertPEM()
	}
	return gm.certPEM
}

// verifyEnvelopeSignature verifies an Ed25519 signature over message using the
// public key from certPEM (which must already be trusted by the CA pool).
func (gm *memberSyncManager) verifyEnvelopeSignature(certPEM, message, signature []byte) error {
	cert, err := gm.parseTrustedCert(certPEM)
	if err != nil {
		return err
	}
	edPub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("cert public key is not ed25519")
	}
	if !ed25519.Verify(edPub, message, signature) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

// configEnvelopeSignable returns the canonical bytes to sign/verify for env:
// the JSON encoding with the Signature field zeroed out.
func configEnvelopeSignable(env ConfigEnvelope) []byte {
	env.Signature = nil
	b, _ := json.Marshal(env)
	return b
}

// ─── publish APIs (called by config-admin nodes) ─────────────────────────────

// PublishConfig encrypts configYAML for targetPeerName using their X25519
// public key (looked up from the local registry cache), signs the envelope
// with this node's Ed25519 key, stores it locally, and lets member sync carry
// the digest plus on-demand fetch distribute it.
//
// The caller must ensure this node's certificate carries the config-admin role
// and that config_sync_peer matches this node's peername on the target node.
func (gm *memberSyncManager) PublishConfig(ctx context.Context, targetPeerName string, configYAML []byte) error {
	localID := gm.runtime.currentIdentity()
	if !localID.HasRole("config-admin") {
		return fmt.Errorf("member-sync: peer %q lacks config-admin role", localID.PeerName)
	}
	// Look up the target's X25519 public key from the registry cache.
	gm.regMu.RLock()
	targetRec, ok := gm.regCache[targetPeerName]
	gm.regMu.RUnlock()
	if !ok {
		return fmt.Errorf("member-sync: target %q %w; ensure it has announced itself", targetPeerName, errTargetNotInRegistry)
	}
	if len(targetRec.Record.X25519Pub) != 32 {
		return fmt.Errorf("member-sync: target %q has invalid X25519 pub key length %d", targetPeerName, len(targetRec.Record.X25519Pub))
	}

	blob, err := pki.ECIESEncrypt(targetRec.Record.X25519Pub, configYAML)
	if err != nil {
		return fmt.Errorf("member-sync: encrypt config for %q: %w", targetPeerName, err)
	}

	env := ConfigEnvelope{
		Version:        1,
		TargetPeerName: targetPeerName,
		IssuerPeerName: localID.PeerName,
		EncryptedBlob:  blob,
		Timestamp:      gm.nextConfigTimestamp(targetPeerName, time.Now()),
		IssuerCertPEM:  gm.localCertPEM(),
	}
	env.Signature = ed25519.Sign(gm.privKey, configEnvelopeSignable(env))

	// Cache locally so we can serve it over fetch/sync requests.
	gm.cfgMu.Lock()
	gm.cfgCache[targetPeerName] = &env
	gm.cfgMu.Unlock()
	gm.queueConnectedPeerSyncs(ctx)

	log.WithFields(log.Fields{
		"target":  targetPeerName,
		"issuer":  env.IssuerPeerName,
		"version": env.Version,
	}).Info("member-sync: config envelope stored")
	return nil
}
