package service

import (
	"context"
	"math/rand/v2"
	"slices"
	"time"

	"pnet/config"
	"pnet/webui"

	"github.com/libp2p/go-libp2p/core/network"
	ma "github.com/multiformats/go-multiaddr"
	log "github.com/sirupsen/logrus"
)

func (m *pathManager) tick() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.countConnections()
	dirty := m.dirty
	m.dirty = make(map[string]struct{})
	_, allDirty := dirty[""]
	sweep := !now.Before(m.nextSweep)
	if sweep {
		m.nextSweep = now.Add(pathHealthInterval)
		m.pruneHistoryLocked(now)
	}
	for id, in := range m.inbound {
		if in.conn.IsClosed() || (in.draining && in.inFlight == 0) ||
			(in.enabled && in.inFlight == 0 && now.Sub(in.lastUse) >= pathActivityWindow+pathHealthInterval) {
			delete(m.inbound, id)
			m.observeDrain(in)
			go m.closePath(in.conn)
		} else if in.draining {
			m.warnDrainLocked(in, now)
		} else if sweep {
			if _, err := m.inboundIdentity(in.conn); err != nil {
				delete(m.inbound, id)
				go m.closePath(in.conn)
			}
		}
	}
	for _, p := range m.peers {
		_, changed := dirty[p.name]
		if sweep || allDirty || changed {
			p.inputDirty = true
		}
		if (sweep || allDirty || changed) &&
			(p.job != nil || (m.settings.EffectiveMode() != config.PathOff && len(p.ordinary) > 0)) {
			if err := m.refreshCandidatesLocked(p, now); err != nil {
				p.lastReason = pathReason(err, "stale")
				m.cancelJobLocked(p)
			}
		}
		m.reviewPreferredLocked(p, now)
		for c, evidence := range p.ordinary {
			if c.IsClosed() || (evidence.active == 0 && now.Sub(evidence.last) >= pathActivityWindow) {
				delete(p.ordinary, c)
			}
		}
		if p.baseline != nil {
			if _, ok := p.ordinary[p.baseline]; !ok {
				p.baseline = nil
				p.eligibleAt = time.Time{}
				p.inputDirty = true
				var last time.Time
				for c, evidence := range p.ordinary {
					if evidence.last.After(last) {
						p.baseline, last = c, evidence.last
					}
				}
			}
		}
	}
	m.dispatchLocked(now)
	if m.settings.EffectiveMode() == config.PathOff {
		return
	}
	for _, p := range m.peers {
		due := !p.recheckAt.IsZero() && !now.Before(p.recheckAt)
		timerDue := ((p.lastReason == "backoff" || p.lastReason == "cooldown") && !now.Before(m.peerNextLocked(p))) ||
			(p.lastReason == "relay_wait" && p.baseline != nil && now.Sub(p.baseline.Stat().Opened) >= pathRelayGrace)
		if len(p.ordinary) > 0 && p.job == nil && p.preferred == nil && (p.inputDirty || due || timerDue) {
			p.inputDirty = false
			m.considerAutoLocked(p, now)
		}
	}
	m.dispatchLocked(now)
}

func pathBaselineTransport(conn network.Conn) string {
	if conn == nil {
		return ""
	}
	for _, component := range conn.RemoteMultiaddr() {
		if component.Code() == ma.P_CIRCUIT {
			return "relay"
		}
	}
	for _, component := range conn.RemoteMultiaddr() {
		switch component.Code() {
		case ma.P_WS, ma.P_WSS:
			return "websocket"
		case ma.P_QUIC_V1:
			return "quic-v1"
		}
	}
	return conn.ConnState().Transport
}

func (m *pathManager) hasOrdinaryQUICLocked(p *pathPeer) bool {
	for c, e := range p.ordinary {
		if !c.IsClosed() && pathBaselineTransport(c) == "quic-v1" &&
			(e.active > 0 || m.now().Sub(e.last) < pathActivityWindow) {
			return true
		}
	}
	return false
}

func (m *pathManager) nativeQUICAfter(p *pathPeer, since time.Time) bool {
	for _, c := range m.runtime.host.Network().ConnsToPeer(p.id) {
		if !c.IsClosed() && !c.Stat().Limited && c.Stat().Opened.After(since) &&
			pathBaselineTransport(c) == "quic-v1" {
			return true
		}
	}
	return false
}

func (m *pathManager) blockedForCurrentIdentityLocked(p *pathPeer, identitySerial string) bool {
	return p.blocked != "" && p.blockStamp == m.peerAuthorization(p, identitySerial, m.policy)
}

func (m *pathManager) peerSupportsPathLocked(p *pathPeer) bool {
	supported := m.remoteSupports(p.id)
	if !supported && p.blocked == "unsupported" {
		p.seenUnsupported = true
	}
	if supported && p.seenUnsupported {
		p.seenUnsupported = false
		if p.blocked == "unsupported" {
			p.blocked = ""
		}
	}
	return supported
}

func (m *pathManager) considerAutoLocked(p *pathPeer, now time.Time) {
	p.recheckAt = time.Time{}
	setReason := func(reason string, clearEligibility bool) {
		if p.lastReason != reason && m.settings.EffectiveMode() == config.PathObserve {
			log.WithField("reason", reason).Debug("pnet path observe decision")
		}
		p.lastReason = reason
		if clearEligibility {
			p.eligibleAt = time.Time{}
		}
	}
	if reason := m.settingsReasonLocked(); reason != "" {
		setReason(reason, true)
		return
	}
	if p.paused || p.draining != nil || p.baseline == nil {
		reason := "no_baseline"
		if p.paused {
			reason = "paused"
		} else if p.draining != nil {
			reason = "draining"
		}
		setReason(reason, true)
		return
	}
	transport := pathBaselineTransport(p.baseline)
	if m.hasOrdinaryQUICLocked(p) || (transport == "relay" && m.nativeQUICAfter(p, p.baseline.Stat().Opened)) {
		setReason("healthy_quic", true)
		return
	}
	if transport != "websocket" && transport != "tcp" && transport != "relay" {
		setReason("no_baseline", true)
		return
	}
	if !m.peerSupportsPathLocked(p) {
		setReason("unsupported", true)
		return
	}
	if len(p.candidates.values) == 0 {
		setReason(p.candidates.emptyReason(), true)
		return
	}
	identity, err := m.verifyBaseline(p.baseline, p.id, p.name)
	if err != nil {
		setReason(pathReason(err, "identity_failed"), true)
		return
	}
	if m.blockedForCurrentIdentityLocked(p, identity.Serial) {
		setReason(p.blocked, true)
		return
	}
	if now.Before(m.peerNextLocked(p)) {
		p.recheckAt = m.peerNextLocked(p)
		reason := "backoff"
		if p.cooling {
			reason = "cooldown"
		}
		setReason(reason, false)
		return
	}
	if transport == "relay" && (now.Sub(p.baseline.Stat().Opened) < pathRelayGrace || m.runtime.diagnostics.relayBusy(p.id)) {
		setReason("relay_wait", true)
		return
	}
	if p.eligibleAt.IsZero() {
		p.eligibleAt = now
	}
	due := p.eligibleAt.Add(pathDebounce)
	if changed := p.changedAt.Add(pathDebounce); changed.After(due) {
		due = changed
	}
	if now.Before(due) {
		p.recheckAt = due
		setReason("waiting", false)
		return
	}
	if m.settings.EffectiveMode() == config.PathObserve {
		setReason("ready", true)
		return
	}
	if len(m.queue) >= pathMaxQueue {
		if p.lastReason != "busy" {
			m.metrics.queueFull.Inc()
		}
		setReason("busy", false)
		p.recheckAt = now.Add(time.Second)
		return
	}
	m.enqueueLocked(p, p.baseline, "optimize", "auto", "", "", identity.Serial)
}

func (m *pathManager) enqueueLocked(p *pathPeer, baseline network.Conn, action, source, ref, requestID, serial string) *pathJob {
	job := &pathJob{
		peer: p, baseline: baseline, key: p.candidates.key, policy: m.policy,
		autoPolicy: m.autoPolicy, version: p.version, requestID: requestID, ref: ref,
		auth: m.peerAuthorization(p, serial, m.policy),
		task: webui.PathTask{ID: newPathToken(), Action: action, Source: source,
			Status: "pending", BaselineRef: m.runtime.diagnostics.ref(baseline)},
	}
	p.job = job
	p.eligibleAt = time.Time{}
	p.lastReason = "pending"
	m.queue = append(m.queue, job)
	return job
}

func (m *pathManager) trimStartsLocked(now time.Time) {
	m.starts = slices.DeleteFunc(m.starts, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
}

func (m *pathManager) peerNextLocked(p *pathPeer) time.Time {
	last := p.lastStart.Add(time.Minute)
	if p.next.After(last) {
		return p.next
	}
	if p.lastStart.IsZero() {
		return time.Time{}
	}
	return last
}

func (m *pathManager) dispatchLocked(now time.Time) {
	m.trimStartsLocked(now)
	for len(m.queue) > 0 && m.active < pathMaxTasks && len(m.starts) < pathMaxStarts {
		i := slices.IndexFunc(m.queue, func(job *pathJob) bool { return job.task.Source == "manual" })
		if i < 0 {
			i = 0
		}
		job := m.queue[i]
		m.queue = slices.Delete(m.queue, i, i+1)
		p := job.peer
		if m.settingsReasonLocked() != "" || job.baseline.IsClosed() || p.job != job ||
			job.policy != m.policy || job.version != p.version || job.key != p.candidates.key ||
			(job.task.Source == "auto" && (p.paused || job.autoPolicy != m.autoPolicy || m.settings.EffectiveMode() != config.PathAuto)) {
			job.task.Status, job.task.Reason, job.task.FinishedAt = "cancelled", "stale", now
			m.recordLocked(job)
			if p.job == job {
				p.job = nil
			}
			continue
		}
		job.ctx, job.cancel = context.WithTimeout(m.ctx, pathTaskTimeout)
		job.task.Status, job.task.StartedAt = "probing", now
		p.lastReason, p.lastStart = "probing", now
		m.active++
		m.starts = append(m.starts, now)
		candidates := p.orderedCandidates()
		go m.runPathJob(job, candidates)
	}
}

func (m *pathManager) reviewPreferredLocked(p *pathPeer, now time.Time) {
	m.warnDrainLocked(p.draining, now)
	path := p.preferred
	if path == nil {
		return
	}
	if path.conn.IsClosed() {
		m.failLocked(p, path, "closed")
		return
	}
	if !m.localAuthorized() {
		m.drainLocked(p, path, "identity_failed")
		go m.closePath(path.conn)
		return
	}
	if rec, ok := m.runtime.registry.get(p.name); ok && rec.PeerID != p.id.String() {
		m.drainLocked(p, path, "stale")
		return
	}
	if path.inFlight == 0 && now.Sub(path.lastUse) >= pathActivityWindow && now.Sub(path.lastSent) >= pathActivityWindow {
		m.drainLocked(p, path, "inactive")
		return
	}
	if path.inFlight == 0 && now.Sub(path.lastUse) >= pathActivityWindow {
		return
	}
	if now.Sub(path.lastHealth) < pathHealthInterval || path.checking ||
		m.active >= pathMaxTasks || len(m.queue) > 0 {
		return
	}
	m.trimStartsLocked(now)
	if len(m.starts) >= pathMaxStarts {
		return
	}
	path.lastHealth, path.checking = now, true
	review := path.baseline != nil && !path.baseline.IsClosed() &&
		now.Sub(path.since) >= pathResidency && now.Sub(path.lastReview) >= pathActivityWindow
	if review {
		path.lastReview = now
	}
	path.inFlight++
	m.active++
	m.starts = append(m.starts, now)
	ctx, cancel := context.WithTimeout(m.ctx, 5*time.Second)
	path.healthStop = cancel
	go m.checkPreferred(ctx, p, path, review)
}

func (m *pathManager) checkPreferred(ctx context.Context, p *pathPeer, path *managedPath, review bool) {
	_, err := m.runtime.verifyPathIdentity(path.conn, p.id)
	reason := pathReason(err, "identity_failed")
	if err == nil {
		if err = m.checkPathRoute(path.candidate); err != nil {
			reason = "unsafe_route"
		}
	}
	if err == nil {
		err = m.singlePathPing(ctx, path.conn)
		reason = pathReason(err, "path_error")
	}
	var regressed bool
	var comparable bool
	if err == nil && review {
		baseline, candidate, err := m.comparePaths(ctx, path.baseline, path.conn)
		comparable = err == nil
		regressed = comparable && qualifiesPath(candidate, baseline)
	}

	m.mu.Lock()
	m.active--
	path.checking = false
	path.healthStop()
	path.healthStop = nil
	path.inFlight--
	if p.preferred == path {
		switch reason {
		case "identity_failed", "denied", "unsafe_route":
			m.drainLocked(p, path, reason)
			if reason != "unsafe_route" {
				go m.closePath(path.conn)
			}
		case "":
			path.failures = 0
			if comparable {
				if regressed {
					path.regressed++
					if path.regressed == 2 {
						p.next = m.now().Add(pathResidency)
						p.cooling = true
						m.drainLocked(p, path, "quality_regression")
					}
				} else {
					path.regressed = 0
				}
			} else if review {
				path.regressed = 0
			}
		case "resource_limit", "cancelled":
		default:
			path.failures++
			if path.failures == 2 {
				m.failLocked(p, path, "health_failed")
			}
		}
	}
	closeNow := m.maybeReleaseLocked(p, path)
	m.mu.Unlock()
	if closeNow {
		m.closePath(path.conn)
	}
	m.signal()
}

func (m *pathManager) finishJobLocked(job *pathJob, status, reason string) {
	p := job.peer
	now := m.now()
	job.task.Status, job.task.Reason, job.task.FinishedAt = status, reason, now
	m.active--
	p.job = nil
	p.lastReason = reason
	p.inputDirty = true
	if p.lastReason == "" {
		p.lastReason = status
	}
	switch reason {
	case "identity_failed", "denied":
		p.blocked, p.blockStamp = reason, job.auth
	case "unsupported":
		if !m.remoteSupports(p.id) {
			break
		}
		// An advertised protocol with a rejected ALPN is a capability mismatch.
		p.blocked, p.blockStamp = reason, job.auth
	case "resource_limit", "busy":
		if later := now.Add(time.Minute); later.After(p.next) {
			p.next = later
		}
	case "timeout", "dial_failed", "path_error", "backoff", "sample_failed", "black_hole", "closed":
		p.cooling = false
		p.failures = min(p.failures+1, 6)
		p.next = now.Add(pathRetryDelay(p.failures, rand.Float64()))
	}
	switch status {
	case "kept":
		p.cooling = true
		p.failures = 0
		p.next = now.Add(10 * time.Minute)
	case "verified", "preferred":
		p.cooling = false
		p.failures = 0
		p.next = time.Time{}
		p.blocked = ""
	}
	m.recordLocked(job)
}

func pathRetryDelay(failures int, sample float64) time.Duration {
	base := min(time.Minute<<(min(max(failures, 1), 6)-1), 30*time.Minute)
	return min(time.Duration(float64(base)*(0.8+sample*0.4)), 30*time.Minute)
}

func (m *pathManager) failLocked(p *pathPeer, path *managedPath, reason string) {
	p.cooling = false
	p.failures = min(p.failures+1, 6)
	p.next = m.now().Add(pathRetryDelay(p.failures, rand.Float64()))
	m.drainLocked(p, path, reason)
}

func activeBusiness(evidence ordinaryBusiness, now time.Time) bool {
	return evidence.active > 0 || (!evidence.last.IsZero() && now.Sub(evidence.last) < pathActivityWindow)
}
