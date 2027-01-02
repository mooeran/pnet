package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"time"

	"pnet/config"
	"pnet/pki"
	"pnet/webui"

	"github.com/libp2p/go-libp2p/core/event"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/multiformats/go-multiaddr"
	log "github.com/sirupsen/logrus"
)

const (
	pathTaskTimeout    = 15 * time.Second
	pathDialTimeout    = 4 * time.Second
	pathActivityWindow = 5 * time.Minute
	pathDebounce       = 15 * time.Second
	pathRelayGrace     = 60 * time.Second
	pathHealthInterval = 60 * time.Second
	pathResidency      = 10 * time.Minute
	pathRefTTL         = 2 * time.Minute
	pathHistoryTTL     = 24 * time.Hour
	pathMaxPeers       = 512
	pathMaxQueue       = 64
	pathMaxTasks       = 2
	pathMaxStarts      = 6
	pathMaxRefs        = 1024
)

type pathNetwork interface {
	SupportsQUICPath() bool
	DialPathChecked(context.Context, peer.ID, multiaddr.Multiaddr, func() error) (network.Conn, error)
	SetPathHandlers(func(network.Conn) bool, network.StreamHandler)
	PathConns() []network.Conn
	NewStreamOnConn(context.Context, network.Conn, protocol.ID) (network.Stream, error)
	CommitPathConn(network.Conn) bool
}

type pathFailure string

func (e pathFailure) Error() string      { return string(e) }
func (e pathFailure) PathReason() string { return string(e) }

func pathReason(err error, fallback string) string {
	var coded interface{ PathReason() string }
	var streamErr *network.StreamError
	var connErr *network.ConnError
	var netErr net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.Is(err, network.ErrResourceLimitExceeded),
		errors.As(err, &streamErr) && (streamErr.ErrorCode == network.StreamResourceLimitExceeded || streamErr.ErrorCode == network.StreamRateLimited),
		errors.As(err, &connErr) && (connErr.ErrorCode == network.ConnResourceLimitExceeded || connErr.ErrorCode == network.ConnRateLimited):
		return "resource_limit"
	case errors.As(err, &coded):
		if reason := coded.PathReason(); reason != "failed" {
			return reason
		}
		return fallback
	default:
		return fallback
	}
}

func isManagedPath(c network.Conn) bool {
	managed, ok := c.(interface{ IsPath() bool })
	return ok && managed.IsPath()
}

type pathPeer struct {
	id   peer.ID
	name string

	baseline  network.Conn
	ordinary  map[network.Conn]ordinaryBusiness
	preferred *managedPath
	draining  *managedPath
	paused    bool
	version   uint64

	candidates pathCandidates
	priority   []netip.AddrPort
	changedAt  time.Time
	eligibleAt time.Time
	inputDirty bool
	recheckAt  time.Time

	next            time.Time
	lastStart       time.Time
	failures        int
	cooling         bool
	blocked         string
	blockStamp      pathAuthorization
	seenUnsupported bool
	lastReason      string
	fallback        string
	job             *pathJob
}

type ordinaryBusiness struct {
	last   time.Time
	active int
}

type pathAuthorization struct {
	remoteSerial   string
	localSerial    string
	policy         uint64
	advertisedCert [32]byte
}

type managedPath struct {
	conn          network.Conn
	baseline      network.Conn
	candidate     pathCandidate
	authorization pathAuthorization
	taskID        string
	auto          bool
	used          bool

	enabled    bool
	checked    bool
	draining   bool
	drainedAt  time.Time
	warned     bool
	inFlight   int
	measuring  bool
	control    network.Stream
	since      time.Time
	lastUse    time.Time
	lastSent   time.Time
	lastHealth time.Time
	lastReview time.Time
	failures   int
	regressed  int
	checking   bool
	healthStop context.CancelFunc
	controlMu  sync.Mutex
}

type pathJob struct {
	peer       *pathPeer
	baseline   network.Conn
	key        [32]byte
	policy     uint64
	autoPolicy uint64
	auth       pathAuthorization
	version    uint64
	task       webui.PathTask
	requestID  string
	ref        string
	ctx        context.Context
	cancel     context.CancelFunc
	committed  bool
}

type pathHistoryEntry struct {
	id        peer.ID
	name      string
	requestID string
	ref       string
	task      webui.PathTask
}

type pathActionRef struct {
	id      peer.ID
	name    string
	conn    network.Conn
	version uint64
	expires time.Time
}

type pathManager struct {
	runtime       *nodeRuntime
	network       pathNetwork
	listenerOptIn bool
	metrics       *pathMetrics
	countedConns  int

	mu         sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	settings   config.PathOptimization
	policy     uint64
	autoPolicy uint64
	peers      map[peer.ID]*pathPeer
	inbound    map[peer.ID]*managedPath
	refs       map[string]pathActionRef
	history    []pathHistoryEntry
	queue      []*pathJob
	starts     []time.Time
	active     int
	wake       chan struct{}
	dirty      map[string]struct{}
	nextSweep  time.Time

	// Wired through the same qualification checks in local-only fixtures.
	now       func() time.Time
	ipAllowed func(netip.Addr, bool) bool
	routeSafe func(config.VpnConfig, netip.Addr) bool
}

func newPathManager(r *nodeRuntime) *pathManager {
	capability, _ := r.host.Network().(pathNetwork)
	if capability != nil && !capability.SupportsQUICPath() {
		capability = nil
	}
	listener := slices.ContainsFunc(r.host.Network().ListenAddresses(), func(addr multiaddr.Multiaddr) bool {
		_, _, err := config.PathEndpoint(addr)
		return err == nil
	})
	return &pathManager{
		runtime: r, network: capability, listenerOptIn: r.cfg.P2P.PathOptimization.Accept && listener,
		metrics:  optimizationMetrics(),
		settings: r.cfg.P2P.PathOptimization, peers: make(map[peer.ID]*pathPeer),
		inbound: make(map[peer.ID]*managedPath), refs: make(map[string]pathActionRef),
		wake: make(chan struct{}, 1), dirty: make(map[string]struct{}),
		now: time.Now, ipAllowed: allowedPathIP, routeSafe: pathRouteSafe,
	}
}

func (m *pathManager) start(ctx context.Context) {
	if m == nil || m.network == nil {
		return
	}
	m.mu.Lock()
	if m.ctx != nil {
		m.mu.Unlock()
		return
	}
	ctx, m.cancel = context.WithCancel(ctx)
	m.ctx = ctx
	m.network.SetPathHandlers(m.admitInbound, m.handleManagedStream)
	m.advertiseReceive(m.listenerOptIn && m.settings.Accept)
	m.mu.Unlock()
	notifiee := &network.NotifyBundle{
		ConnectedF: func(_ network.Network, c network.Conn) {
			m.registryChanged("") // Identify/capability is read outside the notify callback.
		},
		DisconnectedF: func(_ network.Network, c network.Conn) { m.baselineDisconnected(c) },
	}
	m.runtime.host.Network().Notify(notifiee)
	protocols, err := m.runtime.host.EventBus().Subscribe(new(event.EvtPeerProtocolsUpdated))
	var updates <-chan any
	if err == nil {
		updates = protocols.Out()
	}
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		defer m.runtime.host.Network().StopNotify(notifiee)
		if protocols != nil {
			defer protocols.Close()
		}
		for {
			select {
			case <-ctx.Done():
				m.shutdown()
				return
			case <-ticker.C:
			case <-m.wake:
			case value, ok := <-updates:
				if !ok {
					updates = nil
					continue
				}
				e := value.(event.EvtPeerProtocolsUpdated)
				added, removed := slices.Contains(e.Added, pathCheckProtocol), slices.Contains(e.Removed, pathCheckProtocol)
				if !added && !removed {
					continue
				}
				m.mu.Lock()
				if p := m.peers[e.Peer]; p != nil {
					p.inputDirty = true
					if removed {
						m.cancelJobLocked(p)
						if p.blocked == "unsupported" {
							p.seenUnsupported = true
						}
					}
				}
				m.mu.Unlock()
			}
			m.tick()
		}
	}()
}

func (m *pathManager) advertiseReceive(accept bool) {
	if accept {
		// Identify advertises capability, but this protocol is only usable via
		// the isolated ALPN.
		m.runtime.host.SetStreamHandler(pathCheckProtocol, func(s network.Stream) {
			_ = s.ResetWithError(network.StreamGated)
		})
	} else {
		m.runtime.host.RemoveStreamHandler(pathCheckProtocol)
	}
}

func (m *pathManager) configure(settings config.PathOptimization) error {
	if err := settings.Validate(); err != nil {
		return err
	}
	if m == nil {
		return pathFailure("unsupported")
	}
	if m.network == nil {
		m.mu.Lock()
		m.settings = settings
		m.mu.Unlock()
		return nil
	}
	if settings.Accept && !m.listenerOptIn {
		return fmt.Errorf("accept requires a QUIC listener started with path_optimization.accept")
	}
	m.mu.Lock()
	old := m.settings
	m.settings = settings
	policyChanged := old.Enabled != settings.Enabled || !reflect.DeepEqual(old.Peers, settings.Peers)
	autoChanged := old.EffectiveMode() != settings.EffectiveMode()
	if policyChanged {
		m.policy++
	}
	if autoChanged {
		m.autoPolicy++
	}
	for _, p := range m.peers {
		if policyChanged || (autoChanged && p.job != nil && p.job.task.Source == "auto") {
			m.cancelJobLocked(p)
		}
		if policyChanged || autoChanged {
			p.eligibleAt = time.Time{}
			p.recheckAt = time.Time{}
		}
		if p.preferred == nil {
			continue
		}
		if !settings.Enabled || (p.preferred.auto && settings.EffectiveMode() != config.PathAuto) ||
			!reflect.DeepEqual(old.Peers[p.id.String()], settings.Peers[p.id.String()]) {
			m.drainLocked(p, p.preferred, "disabled")
		}
	}
	if old.Accept && !settings.Accept {
		for _, in := range m.inbound {
			m.stopInboundLocked(in)
		}
	}
	m.nextSweep = time.Time{}
	if old.Accept != settings.Accept {
		m.advertiseReceive(settings.Accept)
	}
	m.mu.Unlock()
	m.signal()
	return nil
}

func (m *pathManager) shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.advertiseReceive(false)
	for _, p := range m.peers {
		m.cancelJobLocked(p)
	}
	m.network.SetPathHandlers(nil, nil)
	for _, c := range m.network.PathConns() {
		m.closePath(c)
	}
	m.metrics.managed.Sub(float64(m.countedConns))
	m.countedConns = 0
}

func (m *pathManager) stop() {
	if m == nil || m.network == nil {
		return
	}
	m.mu.Lock()
	cancel := m.cancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *pathManager) signal() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *pathManager) registryChanged(name string) {
	if m == nil || m.network == nil {
		return
	}
	m.mu.Lock()
	if len(m.dirty) < pathMaxQueue {
		m.dirty[name] = struct{}{}
	} else {
		// Re-evaluate all tracked peers when the coalescing queue fills.
		m.dirty = map[string]struct{}{"": {}}
	}
	m.mu.Unlock()
	m.signal()
}

func (m *pathManager) settingsReasonLocked() string {
	switch {
	case m.network == nil:
		return "unsupported"
	case !m.settings.Enabled || m.ctx == nil || m.ctx.Err() != nil:
		return "disabled"
	case !m.localAuthorized():
		return "denied"
	default:
		return ""
	}
}

func (m *pathManager) localAuthorized() bool {
	id := m.runtime.currentIdentity()
	now := m.now()
	return id.HasRole("config-admin") && now.Before(id.NotAfter) && !now.Before(id.NotBefore) &&
		!m.runtime.revocations.IsSerialRevoked(id.Serial)
}

func (m *pathManager) verifyBaseline(c network.Conn, id peer.ID, name string) (pki.Identity, error) {
	if c == nil || c.IsClosed() || isManagedPath(c) || c.RemotePeer() != id || id == m.runtime.host.ID() {
		return pki.Identity{}, pathFailure("no_baseline")
	}
	result, err := m.runtime.verifyPathCertificate(c, id)
	if err != nil || result.Identity.PeerName != name ||
		!m.now().Before(result.Identity.NotAfter) || m.now().Before(result.Identity.NotBefore) {
		return pki.Identity{}, pathFailure("identity_failed")
	}
	if current, ok := m.runtime.registry.get(name); ok && current.PeerID != id.String() {
		return pki.Identity{}, pathFailure("stale")
	}
	return result.Identity, nil
}

func (m *pathManager) remoteSupports(id peer.ID) bool {
	protos, err := m.runtime.host.Peerstore().SupportsProtocols(id, pathCheckProtocol)
	return err == nil && len(protos) == 1
}

func (m *pathManager) ensurePeerLocked(id peer.ID, name string) *pathPeer {
	if p := m.peers[id]; p != nil {
		if p.name == name {
			return p
		}
		m.cancelJobLocked(p)
		if p.preferred != nil {
			m.drainLocked(p, p.preferred, "stale")
		}
		if p.draining != nil {
			return nil
		}
		delete(m.peers, id)
	}
	if len(m.peers) >= pathMaxPeers {
		for key, p := range m.peers {
			if !p.paused && p.job == nil && p.preferred == nil && p.draining == nil &&
				p.blocked == "" && len(p.ordinary) == 0 && !m.now().Before(m.peerNextLocked(p)) {
				delete(m.peers, key)
				break
			}
		}
	}
	if len(m.peers) >= pathMaxPeers {
		return nil
	}
	p := &pathPeer{id: id, name: name, ordinary: make(map[network.Conn]ordinaryBusiness), inputDirty: true}
	m.peers[id] = p
	return p
}

func (m *pathManager) refreshCandidatesLocked(p *pathPeer, now time.Time) error {
	return m.withCandidates(p.id, p.name, now, func(current pathCandidates) error {
		m.updateCandidatesLocked(p, current, now)
		return nil
	})
}

func (m *pathManager) updateCandidatesLocked(p *pathPeer, current pathCandidates, now time.Time) {
	if job := p.job; job != nil && (job.key != current.key || job.auth.advertisedCert != current.advertisedCert) {
		m.cancelJobLocked(p)
	}
	if current.key == p.candidates.key {
		p.candidates = current
		return
	}
	p.priority = p.priority[:0]
	for _, candidate := range current.values {
		if candidate.source == "registry" && !slices.ContainsFunc(p.candidates.values, func(old pathCandidate) bool {
			return old.socket == candidate.socket
		}) {
			p.priority = append(p.priority, candidate.socket)
		}
	}
	p.candidates = current
	p.changedAt = now
	p.inputDirty = true
}

func (p *pathPeer) orderedCandidates() []pathCandidate {
	ordered := slices.Clone(p.candidates.values)
	slices.SortStableFunc(ordered, func(a, b pathCandidate) int {
		ap := slices.Contains(p.priority, a.socket)
		bp := slices.Contains(p.priority, b.socket)
		if ap == bp {
			return 0
		}
		if ap {
			return -1
		}
		return 1
	})
	return ordered
}

func (m *pathManager) cancelJobLocked(p *pathPeer) {
	if p.job == nil {
		return
	}
	if p.job.cancel != nil {
		p.job.cancel()
		return
	}
	job := p.job
	if i := slices.Index(m.queue, job); i >= 0 {
		m.queue = slices.Delete(m.queue, i, i+1)
	}
	job.task.Status, job.task.Reason, job.task.FinishedAt = "cancelled", "cancelled", m.now()
	m.recordLocked(job)
	p.job = nil
}

func (m *pathManager) baselineDisconnected(c network.Conn) {
	m.mu.Lock()
	if p := m.peers[c.RemotePeer()]; p != nil {
		delete(p.ordinary, c)
		if p.baseline == c {
			p.baseline = nil
			p.eligibleAt = time.Time{}
			p.inputDirty = true
		}
		if p.job != nil && p.job.baseline == c {
			m.cancelJobLocked(p)
		}
	}
	m.mu.Unlock()
	m.signal()
}

func (m *pathManager) closePath(c network.Conn) {
	_ = c.Close()
	m.runtime.diagnostics.forget(c)
}

func (m *pathManager) drainLocked(p *pathPeer, candidate *managedPath, reason string) {
	if p.preferred != candidate {
		return
	}
	p.preferred = nil
	p.version++
	candidate.draining = true
	candidate.drainedAt = m.now()
	if candidate.healthStop != nil {
		candidate.healthStop()
	}
	p.fallback = reason
	m.metrics.fallbacks.WithLabelValues(reason).Inc()
	p.draining = candidate
	m.updateHistoryLocked(candidate.taskID, func(task *webui.PathTask) {
		task.Status, task.Reason, task.Draining = "reverted", reason, 1
	})
	if m.maybeReleaseLocked(p, candidate) {
		go m.closePath(candidate.conn)
	}
}

func (m *pathManager) maybeReleaseLocked(p *pathPeer, candidate *managedPath) bool {
	if p.draining == candidate && candidate.inFlight == 0 {
		p.draining = nil
		p.inputDirty = true
		m.updateHistoryLocked(candidate.taskID, func(task *webui.PathTask) { task.Draining = 0 })
		m.observeDrain(candidate)
		return true
	}
	return false
}

func (m *pathManager) stopInboundLocked(in *managedPath) {
	if in.draining {
		return
	}
	in.draining = true
	in.drainedAt = m.now()
	if !in.enabled {
		delete(m.inbound, in.conn.RemotePeer())
		go m.closePath(in.conn)
		return
	}
	if in.control != nil {
		s := in.control
		go func() {
			in.controlMu.Lock()
			defer in.controlMu.Unlock()
			_ = s.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err := s.Write([]byte{pathStop}); err != nil {
				_ = s.Reset()
			}
		}()
	}
}

func (m *pathManager) enforcePolicy(authorizationChanged bool) {
	if m == nil || m.network == nil {
		return
	}
	m.mu.Lock()
	if authorizationChanged {
		m.policy++
	}
	localOK := m.localAuthorized()
	var closeConns []network.Conn
	for _, p := range m.peers {
		if p.job != nil {
			if _, err := m.verifyBaseline(p.job.baseline, p.id, p.name); authorizationChanged || !localOK || err != nil {
				m.cancelJobLocked(p)
			}
		}
		for _, candidate := range []*managedPath{p.preferred, p.draining} {
			if candidate == nil {
				continue
			}
			_, err := m.runtime.verifyPathIdentity(candidate.conn, p.id)
			if !localOK || err != nil {
				m.drainLocked(p, candidate, "identity_failed")
				closeConns = append(closeConns, candidate.conn)
			}
		}
	}
	for _, in := range m.inbound {
		if _, err := m.inboundIdentity(in.conn); err != nil {
			delete(m.inbound, in.conn.RemotePeer())
			closeConns = append(closeConns, in.conn)
		}
	}
	m.nextSweep = time.Time{}
	m.mu.Unlock()
	for _, c := range closeConns {
		_ = c.CloseWithError(network.ConnGated)
		m.runtime.diagnostics.forget(c)
	}
	m.signal()
}

func newPathToken() string {
	var random [16]byte
	_, _ = rand.Read(random[:])
	return hex.EncodeToString(random[:])
}

func (m *pathManager) peerAuthorization(p *pathPeer, serial string, policy uint64) pathAuthorization {
	auth := pathAuthorization{remoteSerial: serial, localSerial: m.runtime.currentIdentity().Serial, policy: policy}
	if gm := m.runtime.memberSyncMgr; gm != nil {
		gm.regMu.RLock()
		cert := gm.regCache[p.name]
		if cert.Record.PeerID == p.id.String() {
			auth.advertisedCert = sha256.Sum256(cert.CertPEM)
		}
		gm.regMu.RUnlock()
	}
	return auth
}

func (m *pathManager) recordLocked(job *pathJob) {
	m.pruneHistoryLocked(m.now())
	count := 0
	for _, entry := range m.history {
		if entry.id == job.peer.id {
			count++
		}
	}
	if count >= 20 {
		i := slices.IndexFunc(m.history, func(e pathHistoryEntry) bool { return e.id == job.peer.id })
		m.history = slices.Delete(m.history, i, i+1)
	}
	if len(m.history) >= 512 {
		m.history = slices.Delete(m.history, 0, 1)
	}
	m.history = append(m.history, pathHistoryEntry{
		id: job.peer.id, name: job.peer.name, requestID: job.requestID, ref: job.ref, task: job.task,
	})
	outcome := job.task.Reason
	if outcome == "" {
		outcome = job.task.Status
	}
	switch outcome {
	case "verified", "preferred", "quality", "ready", "reverted", "no_candidate", "unsupported",
		"denied", "disabled", "busy", "backoff", "timeout", "identity_failed", "resource_limit",
		"cancelled", "stale", "sample_failed", "closed", "path_error", "unsafe_route", "filtered", "dial_failed",
		"black_hole", "no_baseline":
	default:
		outcome = "failed"
	}
	m.metrics.tasks.WithLabelValues(job.task.Action, job.task.Source, outcome).Inc()
	if !job.task.StartedAt.IsZero() && job.baseline != nil {
		m.metrics.duration.WithLabelValues(job.task.Action, "quic-v1").Observe(
			max(0, job.task.FinishedAt.Sub(job.task.StartedAt).Seconds()))
	}
	log.WithFields(log.Fields{"action": job.task.Action, "source": job.task.Source,
		"status": job.task.Status, "reason": job.task.Reason,
		"duration": job.task.FinishedAt.Sub(job.task.StartedAt)}).Debug("pnet path task finished")
}

func (m *pathManager) updateHistoryLocked(id string, update func(*webui.PathTask)) {
	for i := range m.history {
		if m.history[i].task.ID == id {
			update(&m.history[i].task)
			return
		}
	}
}

func (m *pathManager) pruneHistoryLocked(now time.Time) {
	m.history = slices.DeleteFunc(m.history, func(e pathHistoryEntry) bool {
		return !now.Before(e.task.FinishedAt.Add(pathHistoryTTL))
	})
}

func (m *pathManager) warnDrainLocked(in *managedPath, now time.Time) {
	if in != nil && in.draining && !in.warned && now.Sub(in.drainedAt) >= pathResidency {
		in.warned = true
		log.WithField("direction", in.conn.Stat().Direction.String()).Warn("pnet path is still draining active streams")
	}
}
