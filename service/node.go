package service

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"pnet/config"
	"pnet/enroll"
	"pnet/pki"
	"pnet/security/certholder"
	"pnet/tunnel"

	libp2phost "github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	libp2pping "github.com/libp2p/go-libp2p/p2p/protocol/ping"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/quic-go/quic-go"
	log "github.com/sirupsen/logrus"
)

const (
	resolveProtocolID     = "/pnet/naming/resolve/1.0.0"
	registerCheckInterval = 30 * time.Second
	// resolveProxyMaxHops is the maximum number of upstream hops a resolve
	// request may be proxied before the search is abandoned.  This prevents
	// loops in ring/mesh topologies.
	resolveProxyMaxHops = 5
	// registryRecordTTL is how long a member-sync record stays usable for
	// dialing. It is not the Web UI online window.
	registryRecordTTL = 20 * time.Minute
	// presenceOnlineTTL is how long the Web UI keeps a peer online after its
	// last signed announcement. Three heartbeats tolerates one missed gossip
	// round without flapping the badge.
	presenceOnlineTTL = 3 * registryFallbackInterval
	// registryAnnouncementMaxSkew is how far ahead of local time a signed
	// registry timestamp may be while still counting as present in the Web UI.
	registryAnnouncementMaxSkew = presenceOnlineTTL
	// registryCacheMaxFutureSkew is how far ahead of local time a signed
	// registry timestamp may be while still updating dial cache addresses.
	registryCacheMaxFutureSkew = 24 * time.Hour
	aclFileName                = "_acl.yml"
	maxACLFileBytes            = 1 << 20
	maxResolveRequestBytes     = 64 << 10
	maxResolveResponseBytes    = 1 << 20
)

var errPeerCertificateUnavailable = errors.New("peer certificate unavailable from connection security")
var errNoBootAddrConnected = errors.New("no boot_addr connected")

var bootAddrConnectTimeout = 5 * time.Second

type resolveRequest struct {
	PeerName string `json:"peername"`
	// HopsLeft limits upstream proxy chaining to prevent resolution loops.
	// Decremented on each proxy hop; the request is not forwarded further when 0.
	HopsLeft int `json:"hops_left,omitempty"`
}

type resolveResponse struct {
	Found    bool     `json:"found"`
	Error    string   `json:"error,omitempty"`
	PeerName string   `json:"peername,omitempty"`
	PeerID   string   `json:"peerid,omitempty"`
	Addrs    []string `json:"addrs,omitempty"`
}

type registryRecord struct {
	PeerName  string
	Groups    []string
	PeerID    string
	Addrs     []string
	ExpiresAt time.Time
	// SeenAt is the time embedded in the peer's last accepted signed registry
	// announcement. The Web UI uses it for online/offline; ExpiresAt stays the
	// dial TTL.
	SeenAt time.Time
}

type bootRefreshReason uint8

const (
	bootRefreshReconnect bootRefreshReason = iota + 1
	bootRefreshAnnounceNow
)

type centerRegistry struct {
	mu      sync.RWMutex
	records map[string]registryRecord
}

func newCenterRegistry() *centerRegistry {
	return &centerRegistry{records: make(map[string]registryRecord)}
}

// presenceFresh reports whether a signed announcement is recent enough for
// the Web UI to show that peer as online.
func presenceFresh(seen, now time.Time) bool {
	return !seen.IsZero() && !now.After(seen.Add(presenceOnlineTTL))
}

func registryMaxAcceptableUnix(now time.Time) int64 {
	return now.Add(registryAnnouncementMaxSkew).Unix()
}

func registryCacheMaxAcceptableUnix(now time.Time) int64 {
	return now.Add(registryCacheMaxFutureSkew).Unix()
}

func registryUnixWithinFutureBound(timestamp int64, now time.Time, bound time.Duration) bool {
	if timestamp <= 0 {
		return false
	}
	if timestamp > now.Add(bound).Unix() {
		return false
	}
	return !time.Unix(timestamp, 0).After(now.Add(bound))
}

// registryTimestampCacheAcceptable reports whether a signed registry timestamp
// may advance the member-sync cache and dial registry.
func registryTimestampCacheAcceptable(timestamp int64, now time.Time) bool {
	return registryUnixWithinFutureBound(timestamp, now, registryCacheMaxFutureSkew)
}

// registryTimestampAcceptable reports whether a signed registry timestamp may
// populate Web UI presence (SeenAt / online window).
func registryTimestampAcceptable(timestamp int64, now time.Time) bool {
	return registryUnixWithinFutureBound(timestamp, now, registryAnnouncementMaxSkew)
}

// registryCacheTimestampUnusable reports whether a cached registry timestamp
// should not block replacement by an acceptable announcement.
func registryCacheTimestampUnusable(timestamp int64, now time.Time) bool {
	if timestamp <= 0 {
		return false
	}
	if !registryTimestampCacheAcceptable(timestamp, now) {
		return true
	}
	return !registryTimestampAcceptable(timestamp, now)
}

// registrySeenAtFromAnnouncement maps an acceptable signed timestamp to the
// presence clock. Presence must use registryTimestampAcceptable; firstForName
// and newerThanCached implement slow-peer clock compensation on updates.
func registrySeenAtFromAnnouncement(timestamp int64, now time.Time, firstForName, newerThanCached bool) time.Time {
	if timestamp <= 0 || !registryTimestampAcceptable(timestamp, now) {
		return time.Time{}
	}
	seen := time.Unix(timestamp, 0)
	if seen.After(now) {
		return now
	}
	if !firstForName && newerThanCached && now.Sub(seen) <= presenceOnlineTTL {
		return now
	}
	return seen
}

func (r *centerRegistry) upsert(record registryRecord) {
	now := time.Now()
	if record.ExpiresAt.IsZero() {
		record.ExpiresAt = now.Add(registryRecordTTL)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records[record.PeerName] = record
}

func (r *centerRegistry) allAddrs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := time.Now()
	var out []string
	for _, rec := range r.records {
		if !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt) {
			continue
		}
		out = append(out, rec.Addrs...)
	}
	return out
}

func (r *centerRegistry) get(peerName string) (registryRecord, bool) {
	r.mu.RLock()
	record, ok := r.records[peerName]
	r.mu.RUnlock()
	if !ok {
		return registryRecord{}, false
	}
	if !record.ExpiresAt.IsZero() && time.Now().After(record.ExpiresAt) {
		r.mu.Lock()
		record, ok = r.records[peerName]
		if ok && !record.ExpiresAt.IsZero() && time.Now().After(record.ExpiresAt) {
			delete(r.records, peerName)
			ok = false
		}
		r.mu.Unlock()
		if !ok {
			return registryRecord{}, false
		}
	}
	return record, true
}

type nodeRuntime struct {
	cfg           *config.Config
	host          libp2phost.Host
	streamHost    libp2phost.Host
	diagnostics   *connectionDiagnostics
	paths         *pathManager
	identityMu    sync.RWMutex
	identity      pki.Identity
	caFiles       []string
	crlFiles      []string
	registry      *centerRegistry
	verifiedPeers verifiedIdentityProvider
	// mergedCfg holds the local config merged with any remote supplement.
	// Starts as a copy of cfg; updated after config envelopes are applied.
	mergedCfg *config.Config
	// applyMu serializes config applies, lastAppliedConfigHash updates, and initial ACL loading.
	applyMu sync.Mutex
	// policy and acl are live-updated snapshots used by gater/verifier and stream authorizers.
	policyMu sync.RWMutex
	policy   config.PolicyConfig
	acl      *config.ACLConfig
	// relayAddrs holds the circuit-relay multiaddrs obtained via active
	// reservations. Included in member-sync registry announcements so other peers
	// can reach us via relay.
	relayMu    sync.RWMutex
	relayAddrs []ma.Multiaddr
	// relayRefreshCh is signalled when relay_peernames change (e.g. after
	// config merge) so the tracker loop refreshes without waiting for the
	// next ticker tick.
	relayRefreshCh chan struct{}
	// bootRefreshCh is the signal channel for the boot connection loop.
	// Any event that requires an immediate boot_addr reconnect or announce
	// sends a reason to this channel so a single goroutine owns boot-side IO.
	bootRefreshCh chan bootRefreshReason
	// certRenewWakeCh wakes certRenewLoop immediately when local revocation or
	// boot handshake failures suggest an out-of-band certificate/group update.
	certRenewWakeCh chan struct{}
	// renewMu serializes certificate renewal attempts.
	renewMu sync.Mutex
	// configNodeYAMLMu serializes config_dir/<peer>.yml writes and admin renames.
	configNodeYAMLMu sync.Mutex
	// tunnelSvc is the local tunnel resource service. Set from run.go after
	// construction, before start() is called. UpdateResources is called after
	// each successful remote config merge.
	tunnelSvc *tunnel.Service
	// memberSyncMgr is the single source of truth for member and config
	// propagation. start() initializes it on demand when needed.
	memberSyncMgr *memberSyncManager
	// proxyMgr owns the lifetime of ftun, socks5, http, and sni proxy services.
	// Set from run.go after construction. Reloaded after each config merge so
	// the config-sync peer can push proxy/ftun configuration dynamically.
	proxyMgr *proxyManager
	// lastAppliedConfigHash is the SHA-256 of the merged config that was last
	// used to reload services. Compared on every config apply; service restarts
	// are skipped when the config has not changed.
	lastAppliedConfigHash [32]byte
	// hostAlias maps host.pnet to the current default gateway IP for in-process dials.
	hostAlias *hostAliasResolver
	// localCerts is the renewable node certificate shared with the transports.
	// Nil in tests that build a runtime without a host security bundle.
	localCerts *certholder.Holder
	// revocations holds CRLs learned from member-sync / the enroll server.
	revocations *pki.CRLSet
	// enrollServer is the in-process enroll server when enroll_server is enabled.
	enrollServer atomic.Pointer[enroll.Server]
	// registryPresenceHook is invoked when an accepted signed registry
	// announcement contributes mesh presence (Web UI online window).
	registryPresenceHook atomic.Pointer[func(peerName string, sinceSeen, signedAt time.Time)]
}

func (r *nodeRuntime) setRegistryPresenceHook(fn func(peerName string, sinceSeen, signedAt time.Time)) {
	if r == nil {
		return
	}
	if fn == nil {
		r.registryPresenceHook.Store(nil)
		return
	}
	r.registryPresenceHook.Store(&fn)
}

func (r *nodeRuntime) notifyRegistryPresence(peerName string, sinceSeen, signedAt time.Time) {
	if r == nil || peerName == "" || (sinceSeen.IsZero() && signedAt.IsZero()) {
		return
	}
	ptr := r.registryPresenceHook.Load()
	if ptr == nil || *ptr == nil {
		return
	}
	(*ptr)(peerName, sinceSeen, signedAt)
}

// registryAnnouncementPresenceTime maps a signed registry timestamp to the
// mesh presence clock without slow-peer compensation. Heartbeat hooks use this
// so intermediate announcements extend the online window predictably.
func registryAnnouncementPresenceTime(timestamp int64, now time.Time) time.Time {
	if timestamp <= 0 || !registryTimestampAcceptable(timestamp, now) {
		return time.Time{}
	}
	seen := time.Unix(timestamp, 0)
	if seen.After(now) {
		return now
	}
	return seen
}

type verifiedIdentityProvider interface {
	VerifiedIdentity(libp2ppeer.ID) (pki.Identity, bool)
}

type verifiedIdentityCache interface {
	DeleteVerifiedIdentity(libp2ppeer.ID)
}

type verifiedIdentityChainVerifier interface {
	VerifyIdentityFromCertChain([]*x509.Certificate, libp2ppeer.ID) (pki.Identity, error)
}

func newNodeRuntime(cfg *config.Config, host libp2phost.Host, identity pki.Identity, verifiedPeers verifiedIdentityProvider) *nodeRuntime {
	r := &nodeRuntime{
		cfg:             cfg,
		host:            host,
		identity:        cloneIdentity(identity),
		caFiles:         append([]string(nil), cfg.P2P.CAFiles...),
		crlFiles:        append([]string(nil), cfg.P2P.Policy.CRLFiles...),
		registry:        newCenterRegistry(),
		verifiedPeers:   verifiedPeers,
		mergedCfg:       cfg,
		policy:          cfg.P2P.Policy,
		acl:             cfg.P2P.ACL.Clone(),
		relayRefreshCh:  make(chan struct{}, 1),
		bootRefreshCh:   make(chan bootRefreshReason, 4),
		certRenewWakeCh: make(chan struct{}, 1),
		hostAlias:       newHostAliasResolver(),
	}
	// Initialise the hash with the local config so the first remote config apply
	// only triggers service reloads when the supplement actually changes
	// something.
	r.lastAppliedConfigHash = configHash(cfg)
	r.diagnostics = newConnectionDiagnostics()
	if provider, ok := verifiedPeers.(multiVerifiedIdentityProvider); ok && provider.diagnostics != nil {
		r.diagnostics = provider.diagnostics
	}
	if host != nil {
		r.paths = newPathManager(r)
		r.streamHost = newBusinessHost(r)
	}
	// Best-effort eager load so gater callbacks wired before start() see _acl.yml;
	// start() re-checks and returns any error to fail closed on corrupt/invalid _acl.yml.
	_ = r.loadInitialACLFromConfigDir()
	return r
}

func cloneIdentity(id pki.Identity) pki.Identity {
	id.Groups = append([]string(nil), id.Groups...)
	id.Roles = append([]string(nil), id.Roles...)
	return id
}

func (r *nodeRuntime) currentIdentity() pki.Identity {
	if r == nil {
		return pki.Identity{}
	}
	r.identityMu.RLock()
	id := cloneIdentity(r.identity)
	r.identityMu.RUnlock()
	return id
}

func (r *nodeRuntime) updateLocalIdentity(id pki.Identity) {
	if r == nil {
		return
	}
	cloned := cloneIdentity(id)
	r.identityMu.Lock()
	r.identity = cloned
	r.identityMu.Unlock()
	r.paths.enforcePolicy(true)
}

func (r *nodeRuntime) triggerCertRenewCheck() {
	if r == nil || r.certRenewWakeCh == nil {
		return
	}
	select {
	case r.certRenewWakeCh <- struct{}{}:
	default:
	}
}

func (r *nodeRuntime) triggerBootRefresh(reason bootRefreshReason) {
	if r == nil || r.bootRefreshCh == nil {
		return
	}
	select {
	case r.bootRefreshCh <- reason:
	default:
	}
}

func (r *nodeRuntime) clearPeerDialBackoff(peerIDs ...libp2ppeer.ID) {
	if r == nil || r.host == nil || len(peerIDs) == 0 {
		return
	}
	sw, ok := r.host.Network().(*swarm.Swarm)
	if !ok || sw == nil {
		return
	}
	backoff := sw.Backoff()
	if backoff == nil {
		return
	}
	for _, pid := range peerIDs {
		if pid != "" {
			backoff.Clear(pid)
		}
	}
}

func (r *nodeRuntime) clearBootDialBackoff() {
	if r == nil || r.cfg == nil || len(r.cfg.P2P.BootAddrs) == 0 {
		return
	}
	bootInfos, err := parseBootAddrs(r.cfg.P2P.BootAddrs)
	if err != nil || len(bootInfos) == 0 {
		return
	}
	ids := make([]libp2ppeer.ID, 0, len(bootInfos))
	for _, info := range bootInfos {
		ids = append(ids, info.ID)
	}
	r.clearPeerDialBackoff(ids...)
}

func (r *nodeRuntime) registerSelf() {
	if r == nil || r.registry == nil || r.host == nil {
		return
	}
	r.registry.upsert(r.selfRecord())
}

func (r *nodeRuntime) loadInitialACLFromConfigDir() error {
	if r == nil || r.cfg == nil || r.cfg.P2P.ACL != nil || strings.TrimSpace(r.cfg.P2P.ConfigDir) == "" {
		return nil
	}
	localID := r.currentIdentity()
	if !localID.HasRole("config-admin") &&
		!(r.cfg.P2P.ConfigSyncPeer != "" && strings.EqualFold(r.cfg.P2P.ConfigSyncPeer, localID.PeerName)) {
		return nil
	}
	aclCfg, err := loadACLFile(r.cfg.P2P.ConfigDir)
	if err != nil {
		log.WithError(err).WithField("file", aclFileName).Warn("pnet load initial acl config failed")
		return fmt.Errorf("load initial acl %s: %w", aclFileName, err)
	}
	if aclCfg == nil {
		return nil
	}
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	r.policyMu.Lock()
	if r.acl == nil {
		r.acl = aclCfg.Clone()
		if r.mergedCfg != nil {
			mergedCopy := *r.mergedCfg
			mergedCopy.P2P.ACL = aclCfg.Clone()
			r.mergedCfg = &mergedCopy
		}
	}
	r.policyMu.Unlock()
	return nil
}

func (r *nodeRuntime) currentMergedConfig() *config.Config {
	if r == nil {
		return nil
	}
	r.policyMu.RLock()
	cfg := r.mergedCfg
	r.policyMu.RUnlock()
	return cfg
}

func (r *nodeRuntime) start(ctx context.Context) error {
	if err := r.loadInitialACLFromConfigDir(); err != nil {
		return err
	}
	if r.hostAlias != nil {
		r.hostAlias.start(ctx)
	}
	if err := r.ensureMemberSyncManager(ctx); err != nil {
		return err
	}
	libp2pping.NewPingService(r.host)
	// Every node serves resolve streams. Registry/config distribution is handled
	// by memberSyncManager.
	r.registerSelf()
	r.host.SetStreamHandler(resolveProtocolID, r.handleResolveStream)
	r.host.SetStreamHandler(connectionsProtocolID, r.handleConnectionsStream)
	r.startConnectionDiagnostics(ctx)
	r.paths.start(ctx)
	// Sweep any peer connection established during early host initialization
	// before Notify/gater callbacks were wired.
	r.enforcePolicy(ctx)

	if len(r.cfg.P2P.BootAddrs) == 0 {
		// Root node: no upstream, just serve requests.
		return nil
	}
	if err := r.connectBootAddrsWithTimeout(ctx, true); err != nil {
		if !errors.Is(err, errNoBootAddrConnected) && r.canAutoRenewStartup() {
			if renewed, renewErr := r.tryStartupRenewCheck(ctx); renewErr != nil {
				log.WithError(renewErr).Debug("pnet startup renew-check failed")
			} else if renewed {
				r.clearBootDialBackoff()
				err = r.connectBootAddrsWithTimeout(ctx, true)
			}
		}
		if err != nil {
			r.triggerCertRenewCheck()
			if !errors.Is(err, errNoBootAddrConnected) {
				return err
			}
			log.WithError(err).WithField("peername", r.currentIdentity().PeerName).Warn("pnet initial boot_addr connect failed; will retry in background")
		}
	}
	// Start the relay tracker.  It uses relay_peernames from the local config
	// initially; relayRefreshCh triggers a re-run after each config merge.
	go r.relayTrackerLoop(ctx)
	// Build a set of boot_addr peer IDs so we can detect their disconnects.
	bootPeerIDs := make(map[libp2ppeer.ID]struct{})
	if bootInfos, err := parseBootAddrs(r.cfg.P2P.BootAddrs); err == nil {
		for _, info := range bootInfos {
			bootPeerIDs[info.ID] = struct{}{}
		}
	}
	r.host.Network().Notify(&network.NotifyBundle{
		DisconnectedF: func(_ network.Network, conn network.Conn) {
			r.clearVerifiedPeerIdentityIfNoActiveConn(conn)
			if _, ok := bootPeerIDs[conn.RemotePeer()]; ok &&
				r.host.Network().Connectedness(conn.RemotePeer()) != network.Connected {
				r.triggerBootRefresh(bootRefreshReconnect)
			}
		},
	})
	go r.bootConnectionLoop(ctx)
	return nil
}

func (r *nodeRuntime) ensureMemberSyncManager(ctx context.Context) error {
	if r.memberSyncMgr != nil {
		r.memberSyncMgr.start(ctx)
		return nil
	}
	gm, err := newMemberSyncManager(ctx, r, r.cfg.P2P.NodeKeyFile, r.cfg.P2P.NodeCertFile)
	if err != nil {
		return fmt.Errorf("member sync manager: %w", err)
	}
	r.memberSyncMgr = gm
	gm.start(ctx)
	return nil
}

func (r *nodeRuntime) selfRecord() registryRecord {
	localID := r.currentIdentity()
	addrs, _ := addrInfoStrings(r.host.ID(), r.announcedAddrs(nil))
	return registryRecord{
		PeerName:  localID.PeerName,
		Groups:    localID.Groups,
		PeerID:    r.host.ID().String(),
		Addrs:     addrs,
		ExpiresAt: time.Now().Add(registryRecordTTL),
	}
}

func (r *nodeRuntime) announcedAddrs(extra []ma.Multiaddr) []ma.Multiaddr {
	base := append([]ma.Multiaddr(nil), r.host.Addrs()...)
	base = append(base, extra...)

	r.policyMu.RLock()
	externalAddrs := append([]string(nil), r.mergedCfg.P2P.ExternalAddrs...)
	r.policyMu.RUnlock()
	if len(externalAddrs) == 0 {
		return base
	}

	seen := make(map[string]struct{}, len(base)+len(externalAddrs))
	out := make([]ma.Multiaddr, 0, len(base)+len(externalAddrs))
	for _, addr := range base {
		key := addr.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, addr)
	}
	for _, raw := range externalAddrs {
		parsed, err := ma.NewMultiaddr(raw)
		if err != nil {
			log.WithError(err).WithField("external_addr", raw).Warn("pnet ignore invalid merged external_addr")
			continue
		}
		key := parsed.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, parsed)
	}
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// bootConnectionLoop is the single authoritative goroutine responsible for
// maintaining connectivity to configured boot_addrs and triggering immediate
// member-sync bootstrap after connect/reconnect. It runs two modes:
//
//   - Normal: wake up every registerCheckInterval and ensure boot connections
//     stay healthy.
//   - Reconnect: a signal arrives on bootRefreshCh (boot_addr disconnect).
//     Switch to exponential-backoff retry (3 s → 6 s → 12 s → … capped at
//     registerCheckInterval) until at least one boot_addr connection succeeds,
//     then resume normal mode.
func (r *nodeRuntime) bootConnectionLoop(ctx context.Context) {
	const initialBackoff = 3 * time.Second
	ticker := time.NewTicker(registerCheckInterval)
	defer ticker.Stop()
	for {
		// Normal wait: either the renewal ticker fires or a reconnect/register
		// arrives.
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.connectBootAddrsWithTimeout(ctx, false); err != nil {
				r.triggerCertRenewCheck()
				log.WithError(err).WithField("peername", r.currentIdentity().PeerName).Warn("pnet boot_addr maintenance failed")
			}
		case reason := <-r.bootRefreshCh:
			if reason == bootRefreshAnnounceNow {
				if err := r.connectBootAddrsWithTimeout(ctx, true); err != nil {
					r.triggerCertRenewCheck()
					log.WithError(err).WithField("peername", r.currentIdentity().PeerName).Warn("pnet immediate boot_addr sync failed")
				}
				continue
			}
			// A boot_addr disconnected.
			// Retry with backoff until we succeed.
			backoff := initialBackoff
			for {
				timer := time.NewTimer(backoff)
				announceNow := false
			waitLoop:
				for {
					select {
					case <-ctx.Done():
						timer.Stop()
						return
					case rsn := <-r.bootRefreshCh:
						if rsn == bootRefreshAnnounceNow {
							announceNow = true
							timer.Stop()
							break waitLoop
						}
					case <-timer.C:
						break waitLoop
					}
				}
				if announceNow {
					backoff = initialBackoff
				}
				if err := r.connectBootAddrsWithTimeout(ctx, true); err == nil {
					// Success: drain any stale signals, reset ticker and
					// return to normal mode.
					drainBootRefreshCh(r.bootRefreshCh)
					ticker.Reset(registerCheckInterval)
					break
				}
				r.triggerCertRenewCheck()
				log.WithField("peername", r.currentIdentity().PeerName).
					WithField("retry_in", backoff*2).
					Warn("pnet reconnect boot_addr failed, will retry")
				backoff *= 2
				if backoff > registerCheckInterval {
					backoff = registerCheckInterval
				}
			}
		}
	}
}

func drainBootRefreshCh(ch <-chan bootRefreshReason) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

// applyMergedConfig updates the runtime's in-memory policy snapshot and, when
// the config has changed, reloads all dependent services.  source is an
// informational label used in log messages only.
func (r *nodeRuntime) applyMergedConfig(ctx context.Context, merged *config.Config, source string) {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	newHash := configHash(merged)
	var oldExternalAddrs []string

	// Always refresh the in-memory policy and ACL snapshots – this is cheap and
	// security-sensitive (blacklist/CRL/ACL changes must take effect immediately).
	r.policyMu.Lock()
	if r.mergedCfg != nil {
		oldExternalAddrs = append([]string(nil), r.mergedCfg.P2P.ExternalAddrs...)
	}
	oldPolicy := r.policy
	oldACL := r.acl
	r.mergedCfg = merged
	r.policy = merged.P2P.Policy
	r.acl = merged.P2P.ACL.Clone()
	policyChanged := !reflect.DeepEqual(oldPolicy, r.policy)
	aclChanged := !reflect.DeepEqual(oldACL, r.acl)
	r.policyMu.Unlock()

	if policyChanged || aclChanged {
		r.enforcePolicy(ctx)
	}

	if newHash == r.lastAppliedConfigHash {
		log.WithField("source", source).Debug("pnet remote config unchanged, skipping service reload")
		return
	}
	log.WithFields(log.Fields{
		"resource_count": len(merged.Resources),
		"ftun_count":     len(merged.Ftun),
		"socks5":         merged.Socks5.Enabled,
		"http_proxy":     merged.Http.Enabled,
		"sni_proxy":      merged.Sni.Enabled,
	}).Info("pnet remote config changed, reloading services")
	log.WithFields(log.Fields{"source": source, "relay_peernames": merged.P2P.RelayPeerNames}).Debug("pnet remote config source and relay topology")

	if r.tunnelSvc != nil {
		r.tunnelSvc.UpdateResources(merged.Resources)
	}
	if r.proxyMgr != nil {
		if err := r.proxyMgr.Update(merged); err != nil {
			log.WithError(err).WithFields(log.Fields{
				"source":     source,
				"ftun_count": len(merged.Ftun),
				"socks5":     merged.Socks5.Enabled,
				"http_proxy": merged.Http.Enabled,
				"sni_proxy":  merged.Sni.Enabled,
			}).Warn("pnet proxy services reload failed")
			return
		}
	}
	r.lastAppliedConfigHash = newHash
	select {
	case r.relayRefreshCh <- struct{}{}:
	default:
	}
	if !equalStringSlices(oldExternalAddrs, merged.P2P.ExternalAddrs) {
		r.triggerSelfAnnounce(ctx)
	}
}

// configHash returns the SHA-256 digest of cfg's service/proxy/resource fields
// serialised as JSON. Policy and ACL are excluded because they are hot-applied
// in memory via enforcePolicy without restarting proxies or VPN interfaces.
func configHash(cfg *config.Config) [32]byte {
	if cfg == nil {
		return sha256.Sum256(nil)
	}
	copied := *cfg
	copied.P2P.ACL = nil
	copied.P2P.Policy = config.PolicyConfig{}
	b, _ := json.Marshal(&copied)
	return sha256.Sum256(b)
}

// buildConfigSupplement assembles the config supplement for peerName.
// When ConfigDir is set, it loads <ConfigDir>/_acl.yml (if present) and
// <ConfigDir>/<peerName>.yml and returns config-sync payloads such as acl,
// external_addrs, resources, ftun, httptun, relay_peernames and proxy settings.
// Policy is intentionally excluded and remains local-only.
// If _acl.yml exists but fails to read, parse, or validate, buildConfigSupplement
// returns a non-nil error (fail-closed) rather than silently clearing ACLs.
func (r *nodeRuntime) buildConfigSupplement(peerName string) (*config.Config, error) {
	supplement := &config.Config{}
	if r.cfg.P2P.ConfigDir == "" || peerName == "" {
		return supplement, nil
	}
	aclCfg, err := loadACLFile(r.cfg.P2P.ConfigDir)
	if err != nil {
		log.WithError(err).WithField("file", aclFileName).Warn("pnet load central acl config failed")
		return nil, fmt.Errorf("load central acl %s: %w", aclFileName, err)
	}
	if aclCfg != nil {
		supplement.P2P.ACL = aclCfg.Clone()
	}
	cfgPath := filepath.Join(r.cfg.P2P.ConfigDir, peerName+".yml")
	peerCfg, err := config.Load(cfgPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.WithError(err).WithField("peername", peerName).Warn("pnet load peername config failed")
		}
		return supplement, nil
	}
	supplement.P2P.ExternalAddrs = append([]string(nil), peerCfg.P2P.ExternalAddrs...)
	supplement.P2P.RelayPeerNames = append([]string(nil), peerCfg.P2P.RelayPeerNames...)
	if supplement.P2P.ACL == nil && peerCfg.P2P.ACL != nil {
		if err := peerCfg.P2P.ACL.Validate(); err != nil {
			log.WithError(err).WithField("peername", peerName).Warn("pnet invalid fallback peer acl config")
			return nil, fmt.Errorf("invalid acl in %s.yml: %w", peerName, err)
		}
		supplement.P2P.ACL = peerCfg.P2P.ACL.Clone()
	}
	supplement.Resources = append([]config.ResourceConfig(nil), peerCfg.Resources...)
	supplement.Ftun = append([]config.FtunConfig(nil), peerCfg.Ftun...)
	supplement.HttpTun = peerCfg.HttpTun
	supplement.Socks5 = peerCfg.Socks5
	supplement.Http = peerCfg.Http
	supplement.Reverse = peerCfg.Reverse
	supplement.Sni = peerCfg.Sni
	supplement.Vpn = peerCfg.Vpn
	return supplement, nil
}

func loadACLFile(configDir string) (*config.ACLConfig, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, nil
	}
	baseAbs, err := filepath.Abs(configDir)
	if err != nil {
		return nil, err
	}
	dirInfo, err := os.Lstat(baseAbs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("config_dir must not be a symlink")
	}
	if !dirInfo.IsDir() {
		return nil, fmt.Errorf("config_dir is not a directory")
	}
	root, err := os.OpenRoot(baseAbs)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	info, err := root.Lstat(aclFileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s must not be a symlink", aclFileName)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", aclFileName)
	}
	f, err := root.Open(aclFileName)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxACLFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxACLFileBytes {
		return nil, fmt.Errorf("%s exceeds maximum size of %d bytes", aclFileName, maxACLFileBytes)
	}
	return config.ParseACLFile(data)
}

// currentACL returns the live ACL snapshot (thread-safe; nil means same-group fallback).
func (r *nodeRuntime) currentACL() *config.ACLConfig {
	if r == nil {
		return nil
	}
	r.policyMu.RLock()
	acl := r.acl
	r.policyMu.RUnlock()
	return acl
}

// currentPolicy returns a snapshot of the live policy (thread-safe).
func (r *nodeRuntime) currentPolicy() config.PolicyConfig {
	r.policyMu.RLock()
	defer r.policyMu.RUnlock()
	return config.PolicyConfig{
		DeniedPeerNames: append([]string(nil), r.policy.DeniedPeerNames...),
		DeniedGroups:    append([]string(nil), r.policy.DeniedGroups...),
		CRLFiles:        append([]string(nil), r.policy.CRLFiles...),
	}
}

// isPeerDenied returns true when the peer's identity is denied by current policy.
func (r *nodeRuntime) isPeerDenied(identity pki.Identity) bool {
	pol := r.currentPolicy()
	for _, name := range pol.DeniedPeerNames {
		if strings.EqualFold(name, identity.PeerName) {
			return true
		}
	}
	for _, deniedGroup := range pol.DeniedGroups {
		for _, g := range identity.Groups {
			if strings.EqualFold(deniedGroup, g) {
				return true
			}
		}
	}
	return false
}

// enforcePolicy disconnects any connected peers and resets active tunnel/VPN
// streams that are now denied by the current (possibly just-refreshed) policy
// or receiver-side ACL. Safe to call from a goroutine.
func (r *nodeRuntime) enforcePolicy(ctx context.Context) {
	r.paths.enforcePolicy(true)
	if r.host != nil && r.verifiedPeers != nil {
		for _, conn := range r.host.Network().Conns() {
			remotePeer := conn.RemotePeer()
			identity, ok := r.verifiedPeers.VerifiedIdentity(remotePeer)
			if !ok {
				continue
			}
			if err := r.authorizePeerBase(identity); err != nil {
				log.WithError(err).WithFields(log.Fields{"peername": identity.PeerName, "peerid": remotePeer}).
					Warn("pnet disconnecting peer due to policy")
				_ = conn.Close()
				continue
			}
			if conn.Stat().Direction == network.DirInbound {
				if err := r.authorizeInboundConnection(identity); err != nil {
					log.WithError(err).WithFields(log.Fields{"peername": identity.PeerName, "peerid": remotePeer}).
						Warn("pnet disconnecting inbound peer due to acl")
					_ = conn.Close()
				}
			}
		}
	}
	if r.tunnelSvc != nil {
		r.tunnelSvc.EnforceAuthorizer()
	}
	if r.proxyMgr != nil {
		r.proxyMgr.EnforceVPNAuthorizer()
	}
}

func (r *nodeRuntime) connectBootAddrsWithTimeout(parent context.Context, forceSync bool) error {
	return r.connectBootAddrs(parent, forceSync)
}

// connectBootAddrs connects to ALL configured boot_addrs.
// Errors from individual boot_addrs are logged but don't abort the others.
// Returns an error only if ALL connection attempts fail (or boot_addrs is
// empty).
func (r *nodeRuntime) connectBootAddrs(ctx context.Context, forceSync bool) error {
	bootInfos, err := parseBootAddrs(r.cfg.P2P.BootAddrs)
	if err != nil {
		return err
	}
	if len(bootInfos) == 0 {
		return nil
	}
	var lastErr, significantErr error
	var successCount int
	var sawUnreachable, sawOther bool
	for _, info := range bootInfos {
		if ctx.Err() != nil {
			if successCount == 0 {
				return ctx.Err()
			}
			break
		}
		bootCtx, cancel := context.WithTimeout(ctx, bootAddrConnectTimeout)
		started := time.Now()
		r.host.Peerstore().AddAddrs(info.ID, info.Addrs, peerstore.TempAddrTTL)
		newlyConnected := false
		if r.host.Network().Connectedness(info.ID) != network.Connected {
			if err := r.connectWithEvidence(bootCtx, info); err != nil {
				cancel()
				log.WithError(err).WithField("boot_addr", info.ID).Warn("pnet connect boot_addr failed")
				lastErr = err
				if isBootAddrUnreachable(err) {
					sawUnreachable = true
				} else {
					sawOther = true
					significantErr = err
				}
				continue
			}
			newlyConnected = true
		} else if r.diagnostics != nil {
			r.diagnostics.noteDial(info.ID, nil, "already_connected", nil)
		}
		if forceSync || newlyConnected {
			deadline, _ := bootCtx.Deadline()
			log.WithFields(log.Fields{"connect_duration": time.Since(started),
				"sync_budget": max(0, time.Until(deadline))}).Debug("pnet boot group connection ready")
			if err := r.bootstrapBootPeer(bootCtx, info.ID); err != nil {
				cancel()
				log.WithError(err).WithField("boot_addr", info.ID).Warn("pnet sync with boot_addr failed")
				lastErr = err
				sawOther = true
				significantErr = err
				continue
			}
		}
		cancel()
		successCount++
	}
	if successCount > 0 && forceSync {
		r.triggerSelfAnnounce(ctx)
	}
	if successCount == 0 {
		if sawUnreachable && !sawOther {
			return fmt.Errorf("%w: failed to sync with any boot_addr: %w", errNoBootAddrConnected, lastErr)
		}
		if significantErr != nil {
			lastErr = significantErr
		}
		return fmt.Errorf("failed to sync with any boot_addr: %w", lastErr)
	}
	return nil
}

func isBootAddrUnreachable(err error) bool {
	if err == nil {
		return false
	}
	var aggregate *swarm.DialError
	if errors.As(err, &aggregate) && len(aggregate.DialErrors) > 0 {
		if aggregate.Skipped > 0 {
			return false
		}
		for _, attempt := range aggregate.DialErrors {
			if !isBootAddrUnreachable(attempt.Cause) {
				return false
			}
		}
		return true
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "certificate") || strings.Contains(s, "peerid mismatch") ||
		strings.Contains(s, "negotiate security protocol") {
		return false
	}
	if errors.Is(err, swarm.ErrDialBackoff) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) {
		return true
	}
	return strings.Contains(s, "connection refused") ||
		strings.Contains(s, "i/o timeout") ||
		strings.Contains(s, "context deadline exceeded") ||
		strings.Contains(s, "no route to host") ||
		strings.Contains(s, "network is unreachable")
}

func (r *nodeRuntime) bootstrapBootPeer(ctx context.Context, centerID libp2ppeer.ID) error {
	if r.memberSyncMgr == nil {
		return fmt.Errorf("member sync manager is not initialized")
	}
	return r.memberSyncMgr.syncStateWithPeer(ctx, centerID)
}

func (r *nodeRuntime) triggerSelfAnnounce(ctx context.Context) {
	if r.memberSyncMgr == nil {
		return
	}
	r.memberSyncMgr.TriggerAnnounce(ctx, true)
}

func hashStrings(values []string) [32]byte {
	hasher := sha256.New()
	for _, value := range values {
		_, _ = hasher.Write([]byte(value))
		_, _ = hasher.Write([]byte{0})
	}
	var out [32]byte
	copy(out[:], hasher.Sum(nil))
	return out
}

// resolvePeer resolves a peername to addresses.  It first checks the local
// registry; if not found it queries boot_addr peers sequentially.
func (r *nodeRuntime) resolvePeer(ctx context.Context, target string) (*resolveResponse, error) {
	if record, ok := r.registry.get(target); ok {
		return &resolveResponse{Found: true, PeerName: record.PeerName, PeerID: record.PeerID, Addrs: append([]string(nil), record.Addrs...)}, nil
	}
	return r.queryResolve(ctx, target, resolveProxyMaxHops)
}

// queryResolve sends a resolve request to each boot_addr sequentially,
// returning the first positive response.  hopsLeft is included in the request
// so the remote node can continue proxying upstream (TTL-style loop prevention).
func (r *nodeRuntime) queryResolve(ctx context.Context, target string, hopsLeft int) (*resolveResponse, error) {
	bootInfos, err := parseBootAddrs(r.cfg.P2P.BootAddrs)
	if err != nil {
		return nil, err
	}
	if len(bootInfos) == 0 {
		return nil, fmt.Errorf("resolve %s: not found (no boot_addrs configured)", target)
	}
	var lastErr error
	for _, info := range bootInfos {
		resp, err := r.sendResolveRequest(ctx, info.ID, info.Addrs, target, hopsLeft)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.Found {
			return resp, nil
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("resolve %s: %w", target, lastErr)
	}
	return nil, fmt.Errorf("resolve %s: not found", target)
}

func decodeResolveResponse(r io.Reader) (*resolveResponse, error) {
	reader := &io.LimitedReader{R: r, N: maxResolveResponseBytes}
	var response resolveResponse
	if err := json.NewDecoder(reader).Decode(&response); err != nil {
		if reader.N == 0 {
			return nil, fmt.Errorf("resolve response exceeded %d bytes", maxResolveResponseBytes)
		}
		return nil, fmt.Errorf("decode resolve response: %w", err)
	}
	return &response, nil
}

func (r *nodeRuntime) sendResolveRequest(ctx context.Context, peerID libp2ppeer.ID, addrs []ma.Multiaddr, target string, hopsLeft int) (*resolveResponse, error) {
	r.host.Peerstore().AddAddrs(peerID, addrs, peerstore.TempAddrTTL)
	if err := r.connectWithEvidence(ctx, libp2ppeer.AddrInfo{ID: peerID, Addrs: addrs}); err != nil {
		return nil, fmt.Errorf("connect %s: %w", peerID, err)
	}
	stream, err := r.host.NewStream(ctx, peerID, resolveProtocolID)
	if err != nil {
		return nil, fmt.Errorf("open resolve stream: %w", err)
	}
	defer stream.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = stream.Reset() })
	defer stopCancel()
	if err := json.NewEncoder(stream).Encode(&resolveRequest{PeerName: target, HopsLeft: hopsLeft}); err != nil {
		return nil, fmt.Errorf("encode resolve request: %w", err)
	}
	response, err := decodeResolveResponse(stream)
	if err != nil {
		return nil, err
	}
	if !stopCancel() {
		return nil, ctx.Err()
	}
	return response, nil
}

func (r *nodeRuntime) pingPeer(ctx context.Context, target string) (time.Duration, error) {
	resolved, err := r.resolvePeer(ctx, target)
	if err != nil {
		return 0, err
	}
	peerID, err := libp2ppeer.Decode(resolved.PeerID)
	if err != nil {
		return 0, fmt.Errorf("decode peerid %s: %w", resolved.PeerID, err)
	}
	addrInfo, err := decodeAddrInfo(peerID, resolved.Addrs)
	if err != nil {
		return 0, err
	}
	r.host.Peerstore().AddAddrs(addrInfo.ID, addrInfo.Addrs, peerstore.TempAddrTTL)
	ctx = network.WithAllowLimitedConn(ctx, "ping")
	if err := r.connectWithEvidence(ctx, *addrInfo); err != nil {
		return 0, fmt.Errorf("connect target %s: %w", target, err)
	}
	results := libp2pping.Ping(ctx, r.host, addrInfo.ID)
	select {
	case result := <-results:
		return result.RTT, result.Error
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (r *nodeRuntime) verifyConnectedPeerIdentity(conn network.Conn, remotePeer libp2ppeer.ID) (*pki.VerifyResult, string, error) {
	if conn != nil {
		if isManagedPath(conn) {
			result, err := r.verifyPathIdentity(conn, remotePeer)
			return result, "transport-cert", err
		}
		verifyResult, err := r.verifyPeerIdentityFromConn(conn, remotePeer)
		if err == nil {
			if err := r.authorizeConnIdentity(conn, verifyResult.Identity); err != nil {
				return nil, "", err
			}
			return verifyResult, "transport-cert", nil
		}
		if !errors.Is(err, errPeerCertificateUnavailable) {
			return nil, "", err
		}
	}
	if r.verifiedPeers != nil {
		if identity, ok := r.verifiedPeers.VerifiedIdentity(remotePeer); ok {
			if err := r.authorizeConnIdentity(conn, identity); err != nil {
				return nil, "", err
			}
			return &pki.VerifyResult{
				Identity:      identity,
				ChainVerified: true,
				CRLChecked:    len(r.crlFiles) > 0,
			}, "connect-cert", nil
		}
	}
	if conn == nil {
		return nil, "", fmt.Errorf("connect-cert mode requires a verified identity from transport security")
	}
	return nil, "", fmt.Errorf("connect-cert mode requires a verified identity from transport security")
}

func aclPeerFromIdentity(identity pki.Identity) config.ACLPeer {
	return config.ACLPeer{
		PeerName: identity.PeerName,
		Groups:   identity.Groups,
	}
}

func (r *nodeRuntime) authorizeConnIdentity(conn network.Conn, identity pki.Identity) error {
	if conn != nil && conn.Stat().Direction == network.DirOutbound {
		return r.authorizePeerBase(identity)
	}
	return r.authorizeInboundConnection(identity)
}

func (r *nodeRuntime) authorizePeerBase(identity pki.Identity) error {
	if r.isPeerDenied(identity) {
		return fmt.Errorf("peer %s is denied by policy", identity.PeerName)
	}
	// Cached identities predate CRLs learned later; recheck the serial.
	if r.revocations.IsSerialRevoked(identity.Serial) {
		return fmt.Errorf("peer %s certificate %s is revoked", identity.PeerName, identity.Serial)
	}
	return nil
}

func (r *nodeRuntime) authorizeInboundConnection(identity pki.Identity) error {
	if err := r.authorizePeerBase(identity); err != nil {
		return err
	}
	acl := r.currentACL()
	localID := r.currentIdentity()
	if !acl.AllowInboundConn(aclPeerFromIdentity(identity), aclPeerFromIdentity(localID)) {
		if acl == nil {
			return fmt.Errorf("peer %s does not share a group with local peer %s", identity.PeerName, localID.PeerName)
		}
		return fmt.Errorf("peer %s is not allowed to connect to local peer %s by acl", identity.PeerName, localID.PeerName)
	}
	return nil
}

func (r *nodeRuntime) authorizeInboundCapability(identity pki.Identity, cap string) error {
	if err := r.authorizePeerBase(identity); err != nil {
		return err
	}
	acl := r.currentACL()
	localID := r.currentIdentity()
	if !acl.AllowCapability(aclPeerFromIdentity(identity), aclPeerFromIdentity(localID), cap) {
		if acl == nil {
			return fmt.Errorf("peer %s does not share a group with local peer %s", identity.PeerName, localID.PeerName)
		}
		return fmt.Errorf("peer %s is not allowed capability %q on local peer %s by acl", identity.PeerName, cap, localID.PeerName)
	}
	return nil
}

func (r *nodeRuntime) authorizeInboundResource(identity pki.Identity, resourceName string) error {
	return r.authorizeInboundCapability(identity, resourceName)
}

func (r *nodeRuntime) authorizeInboundVPN(identity pki.Identity) error {
	return r.authorizeInboundCapability(identity, config.ACLCapVPN)
}

func (r *nodeRuntime) allowUpgradedInboundConn(conn network.Conn) bool {
	if r == nil || conn == nil {
		return true
	}
	if _, _, err := r.verifyConnectedPeerIdentity(conn, conn.RemotePeer()); err != nil {
		r.peerLogEntry(conn.RemotePeer()).WithError(err).Warn("pnet gater: rejecting inbound peer connection")
		return false
	}
	return true
}

func (r *nodeRuntime) isBootstrapControlPeer(remotePeer libp2ppeer.ID, identity pki.Identity) bool {
	if r == nil || r.cfg == nil {
		return false
	}
	if syncPeer := strings.TrimSpace(r.cfg.P2P.ConfigSyncPeer); syncPeer != "" && strings.EqualFold(syncPeer, identity.PeerName) {
		return true
	}
	if remotePeer != "" && len(r.cfg.P2P.BootAddrs) > 0 {
		if bootInfos, err := parseBootAddrs(r.cfg.P2P.BootAddrs); err == nil {
			for _, info := range bootInfos {
				if info.ID == remotePeer {
					return true
				}
			}
		}
	}
	return false
}

// authorizeControlStream enforces receiver-side ACLCapControl on control-plane
// streams (member-sync, resolve, CRL fetch). For client-initiated outbound
// connections to configured boot_addrs / config_sync_peer, reverse control
// streams are permitted so fresh nodes can bootstrap _acl.yml before having it.
func (r *nodeRuntime) authorizeControlStream(stream network.Stream) error {
	if r == nil || stream == nil {
		return fmt.Errorf("control stream runtime not initialized")
	}
	conn := stream.Conn()
	if conn == nil {
		return fmt.Errorf("control stream connection unavailable")
	}
	remotePeer := conn.RemotePeer()
	verifyResult, _, err := r.verifyConnectedPeerIdentity(conn, remotePeer)
	if err != nil {
		return err
	}
	identity := verifyResult.Identity
	if err := r.authorizeInboundCapability(identity, config.ACLCapControl); err == nil {
		return nil
	} else if conn.Stat().Direction == network.DirOutbound && r.isBootstrapControlPeer(remotePeer, identity) {
		return nil
	} else {
		return err
	}
}

type runtimeRelayACLFilter struct {
	runtime *nodeRuntime
}

func (r *nodeRuntime) relayACLFilter() relayv2.ACLFilter {
	return runtimeRelayACLFilter{runtime: r}
}

func (f runtimeRelayACLFilter) AllowReserve(p libp2ppeer.ID, _ ma.Multiaddr) bool {
	return f.allowControlPeer(p)
}

func (f runtimeRelayACLFilter) AllowConnect(src libp2ppeer.ID, _ ma.Multiaddr, dest libp2ppeer.ID) bool {
	return f.allowControlPeer(src) && f.allowControlPeer(dest)
}

func (f runtimeRelayACLFilter) allowControlPeer(p libp2ppeer.ID) bool {
	if f.runtime == nil || f.runtime.verifiedPeers == nil {
		return false
	}
	identity, ok := f.runtime.verifiedPeers.VerifiedIdentity(p)
	if !ok {
		return false
	}
	return f.runtime.authorizeInboundCapability(identity, config.ACLCapControl) == nil
}

func hasSharedGroup(localGroups, remoteGroups []string) bool {
	for _, localGroup := range localGroups {
		for _, remoteGroup := range remoteGroups {
			if strings.EqualFold(localGroup, remoteGroup) {
				return true
			}
		}
	}
	return false
}

func (r *nodeRuntime) peerLogFields(peerID libp2ppeer.ID) log.Fields {
	fields := log.Fields{
		"peer":   peerID.String(),
		"peerid": peerID.String(),
	}
	if r == nil || r.verifiedPeers == nil {
		return fields
	}
	identity, ok := r.verifiedPeers.VerifiedIdentity(peerID)
	if !ok {
		return fields
	}
	if identity.PeerName != "" {
		fields["peername"] = identity.PeerName
	}
	if len(identity.Groups) > 0 {
		fields["groups"] = append([]string(nil), identity.Groups...)
	}
	return fields
}

func (r *nodeRuntime) peerLogEntry(peerID libp2ppeer.ID) *log.Entry {
	return log.WithFields(r.peerLogFields(peerID))
}

func (r *nodeRuntime) clearVerifiedPeerIdentity(peerID libp2ppeer.ID) {
	if r == nil || r.verifiedPeers == nil || peerID == "" {
		return
	}
	if cache, ok := r.verifiedPeers.(verifiedIdentityCache); ok {
		cache.DeleteVerifiedIdentity(peerID)
	}
}

func (r *nodeRuntime) clearVerifiedPeerIdentityIfNoActiveConn(disconnected network.Conn) {
	if r == nil || disconnected == nil {
		return
	}
	peerID := disconnected.RemotePeer()
	if peerID == "" {
		return
	}
	if r.host != nil {
		disconnectedID := disconnected.ID()
		conns := r.host.Network().ConnsToPeer(peerID)
		states := make([]peerConnState, 0, len(conns))
		for _, conn := range conns {
			states = append(states, conn)
		}
		if hasOtherActivePeerConn(states, disconnectedID) {
			return
		}
	}
	r.clearVerifiedPeerIdentity(peerID)
}

type peerConnState interface {
	ID() string
	IsClosed() bool
}

func hasOtherActivePeerConn(conns []peerConnState, disconnectedID string) bool {
	for _, conn := range conns {
		if conn == nil || conn.IsClosed() || conn.ID() == disconnectedID {
			continue
		}
		return true
	}
	return false
}

func (r *nodeRuntime) verifyPeerIdentityFromConn(conn network.Conn, remotePeer libp2ppeer.ID) (*pki.VerifyResult, error) {
	certs, err := peerCertificatesFromConn(conn)
	if err != nil {
		return nil, err
	}
	if verifier, ok := r.verifiedPeers.(verifiedIdentityChainVerifier); ok {
		identity, err := verifier.VerifyIdentityFromCertChain(certs, remotePeer)
		if err == nil {
			return &pki.VerifyResult{
				Identity:      identity,
				ChainVerified: true,
				CRLChecked:    len(r.crlFiles) > 0,
			}, nil
		}
	}
	verifyResult, err := pki.VerifyCertificateChain(certs, pki.VerifyOptions{
		CAFiles:     r.caFiles,
		CRLFiles:    r.crlFiles,
		VerifyTime:  time.Now(),
		Revocations: r.revocations,
	})
	if err != nil {
		return nil, err
	}
	if verifyResult.Identity.PeerID != "" && verifyResult.Identity.PeerID != remotePeer.String() {
		return nil, fmt.Errorf("peerid mismatch: cert=%s conn=%s", verifyResult.Identity.PeerID, remotePeer)
	}
	return verifyResult, nil
}

func peerCertificatesFromConn(conn network.Conn) ([]*x509.Certificate, error) {
	type asConn interface {
		As(target any) bool
	}
	var unwrap asConn
	if candidate, ok := conn.(asConn); ok {
		unwrap = candidate
	} else if candidate, ok := any(conn.Stat()).(asConn); ok {
		unwrap = candidate
	}
	if unwrap == nil {
		return nil, errPeerCertificateUnavailable
	}
	var secured interface{ PeerCertificates() []*x509.Certificate }
	if unwrap.As(&secured) {
		if certs := secured.PeerCertificates(); len(certs) > 0 {
			return certs, nil
		}
		return nil, fmt.Errorf("secured connection has no peer certificate")
	}
	var qconn *quic.Conn
	if !unwrap.As(&qconn) || qconn == nil {
		return nil, errPeerCertificateUnavailable
	}
	certs := qconn.ConnectionState().TLS.PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("quic connection did not expose peer certificates")
	}
	return certs, nil
}

func (r *nodeRuntime) handleResolveStream(stream network.Stream) {
	defer stream.Close()
	if err := r.authorizeControlStream(stream); err != nil {
		log.WithError(err).Debug("pnet resolve: rejecting unauthorized peer")
		writeJSON(stream, resolveResponse{Found: false, Error: "unauthorized"})
		return
	}
	var request resolveRequest
	if err := json.NewDecoder(io.LimitReader(stream, maxResolveRequestBytes)).Decode(&request); err != nil {
		writeJSON(stream, resolveResponse{Found: false, Error: fmt.Sprintf("decode request: %v", err)})
		return
	}
	// Check local registry first.
	record, ok := r.registry.get(request.PeerName)
	if ok {
		writeJSON(stream, resolveResponse{Found: true, PeerName: record.PeerName, PeerID: record.PeerID, Addrs: append([]string(nil), record.Addrs...)})
		return
	}
	// Not found locally – optionally proxy to this node's own boot_addrs.
	// Only enabled when resolve_proxy_upstream: true in config.
	// HopsLeft prevents loops: decremented on each hop, not forwarded when 0.
	if r.cfg.P2P.ResolveProxyUpstream && request.HopsLeft > 0 && len(r.cfg.P2P.BootAddrs) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if resp, err := r.queryResolve(ctx, request.PeerName, request.HopsLeft-1); err == nil && resp.Found {
			writeJSON(stream, resp)
			return
		}
	}
	writeJSON(stream, resolveResponse{Found: false, Error: "peername not found"})
}

// parseBootAddrs parses each address string in bootAddrs into an AddrInfo.
// Each entry must be a full libp2p multiaddr including the /p2p/<peerID> component.
func parseBootAddrs(bootAddrs []string) ([]libp2ppeer.AddrInfo, error) {
	out := make([]libp2ppeer.AddrInfo, 0, len(bootAddrs))
	type group struct {
		index int
		addrs map[string]struct{}
	}
	groups := make(map[libp2ppeer.ID]group)
	for _, raw := range bootAddrs {
		info, err := libp2ppeer.AddrInfoFromString(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("parse boot_addr %q: %w", raw, err)
		}
		g, ok := groups[info.ID]
		if !ok {
			g = group{index: len(out), addrs: make(map[string]struct{})}
			groups[info.ID] = g
			out = append(out, libp2ppeer.AddrInfo{ID: info.ID})
		}
		for _, addr := range info.Addrs {
			key := string(addr.Bytes())
			if _, seen := g.addrs[key]; !seen {
				g.addrs[key] = struct{}{}
				out[g.index].Addrs = append(out[g.index].Addrs, addr)
			}
		}
	}
	return out, nil
}

func (r *nodeRuntime) connectWithEvidence(ctx context.Context, info libp2ppeer.AddrInfo) error {
	if r.diagnostics != nil {
		for _, addr := range info.Addrs {
			r.diagnostics.noteDial(info.ID, addr, "input", nil)
		}
	}
	err := r.host.Connect(ctx, info)
	if r.diagnostics != nil {
		reason := "connect_returned"
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			reason = "timeout"
		case errors.Is(err, context.Canceled):
			reason = "cancelled"
		case err != nil:
			reason = "connect_failed"
		}
		r.diagnostics.noteDial(info.ID, nil, reason, nil)
	}
	return err
}

func addrInfoStrings(peerID libp2ppeer.ID, addrs []ma.Multiaddr) ([]string, error) {
	fullAddrs, err := libp2ppeer.AddrInfoToP2pAddrs(&libp2ppeer.AddrInfo{ID: peerID, Addrs: addrs})
	if err != nil {
		return nil, fmt.Errorf("build p2p addrs: %w", err)
	}
	out := make([]string, 0, len(fullAddrs))
	for _, addr := range fullAddrs {
		out = append(out, addr.String())
	}
	return out, nil
}

func decodeAddrInfo(peerID libp2ppeer.ID, rawAddrs []string) (*libp2ppeer.AddrInfo, error) {
	out := &libp2ppeer.AddrInfo{ID: peerID}
	for _, raw := range rawAddrs {
		parsed, err := libp2ppeer.AddrInfoFromString(raw)
		if err != nil {
			continue
		}
		out.Addrs = append(out.Addrs, parsed.Addrs...)
	}
	if len(out.Addrs) == 0 {
		return nil, fmt.Errorf("no usable addresses for peer %s", peerID)
	}
	return out, nil
}

func filterReportedAddrStrings(peerID libp2ppeer.ID, rawAddrs []string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(rawAddrs))
	for _, raw := range rawAddrs {
		parsed, err := libp2ppeer.AddrInfoFromString(raw)
		if err != nil || parsed.ID != peerID {
			continue
		}
		for _, addr := range parsed.Addrs {
			full := addr.Encapsulate(ma.StringCast("/p2p/" + peerID.String())).String()
			if _, ok := seen[full]; ok {
				continue
			}
			seen[full] = struct{}{}
			out = append(out, full)
		}
	}
	return out
}

func writeJSON(stream network.Stream, payload any) {
	_ = json.NewEncoder(stream).Encode(payload)
}
