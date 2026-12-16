package httptun

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	feedbackWindow         = 30 * time.Minute
	feedbackBucketWidth    = 30 * time.Second
	feedbackBucketCount    = int(feedbackWindow / feedbackBucketWidth)
	feedbackMaxRoutes      = 64
	feedbackMinLong        = time.Minute
	feedbackCommonWindow   = 2 * time.Minute
	feedbackFaultFreshness = 10 * time.Minute
	feedbackReportInterval = 5 * time.Minute
)

type feedbackKey struct {
	ip       netip.Addr
	protocol tunnelProtocol
}

type feedbackCounts struct {
	sessions, established, abnormal        uint64
	transportFaults, longTransportFaults   uint64
	long, longAbnormal, rotations, rebound uint64
	exposure, longExposure                 time.Duration
	qualified, qualifiedFaults             uint64
	qualifiedExposure                      time.Duration
}

func (c *feedbackCounts) add(b feedbackCounts) {
	c.sessions += b.sessions
	c.established += b.established
	c.abnormal += b.abnormal
	c.long += b.long
	c.longAbnormal += b.longAbnormal
	c.transportFaults += b.transportFaults
	c.longTransportFaults += b.longTransportFaults
	c.rotations += b.rotations
	c.rebound += b.rebound
	c.exposure += b.exposure
	c.longExposure += b.longExposure
	c.qualified += b.qualified
	c.qualifiedFaults += b.qualifiedFaults
	c.qualifiedExposure += b.qualifiedExposure
}

type feedbackBucket struct {
	at, lastQualifiedFault time.Time
	feedbackCounts
}

type feedbackHistory struct {
	lastSample, lastTrustedFault time.Time
	buckets                      [feedbackBucketCount]feedbackBucket
}

type feedbackTotals struct {
	feedbackCounts
	independentFaults int
	lastFault         time.Time
}

func (h *feedbackHistory) totals(now, since time.Time) feedbackTotals {
	var totals feedbackTotals
	var previousFault time.Time
	for i := feedbackBucketCount - 1; i >= 0; i-- {
		at := now.Truncate(feedbackBucketWidth).Add(-time.Duration(i) * feedbackBucketWidth)
		b := h.buckets[bucketIndex(at)]
		if !b.at.Equal(at) || at.Before(since) {
			continue
		}
		totals.add(b.feedbackCounts)
		if b.lastQualifiedFault.IsZero() || b.lastQualifiedFault.Before(since) {
			continue
		}
		totals.lastFault = b.lastQualifiedFault
		if previousFault.IsZero() || b.lastQualifiedFault.Sub(previousFault) >= feedbackBucketWidth {
			totals.independentFaults++
			previousFault = b.lastQualifiedFault
		}
	}
	return totals
}

func bucketIndex(at time.Time) int {
	bucket := at.Unix() / int64(feedbackBucketWidth/time.Second)
	return int((bucket%int64(feedbackBucketCount) + int64(feedbackBucketCount)) % int64(feedbackBucketCount))
}

type feedbackAction struct {
	selection edgeSelection
	protocol  tunnelProtocol
	alternate netip.Addr
	at        time.Time
	cutoff    time.Time
}

type feedbackDial struct {
	selection edgeSelection
}

type edgeFeedback struct {
	mode       string
	canPropose bool
	instance   uint64

	mu            sync.Mutex
	history       map[feedbackKey]*feedbackHistory
	pending       feedbackAction
	action        feedbackAction
	inFlight      *feedbackDial
	evidenceAfter time.Time
}

func newEdgeFeedback(mode string, canPropose bool, instance uint64) *edgeFeedback {
	if mode == "" || mode == "off" {
		return nil
	}
	return &edgeFeedback{mode: mode, canPropose: canPropose, instance: instance, history: make(map[feedbackKey]*feedbackHistory)}
}

func (f *edgeFeedback) record(v sessionSnapshot) {
	if f != nil {
		f.recordAt(v, time.Now())
	}
}

func (f *edgeFeedback) recordAt(v sessionSnapshot, now time.Time) {
	route := v.route
	if !route.ip.IsValid() || route.protocol == protocolUnknown || route.protocol == protocolMixed ||
		v.routeMixed || v.routeUnseen || v.ended.After(now) || !v.ended.After(now.Add(-feedbackWindow)) {
		return
	}
	key := feedbackKey{route.ip, route.protocol}
	activeDown := min(v.downExposure, feedbackWindow)
	counts := feedbackCounts{
		sessions: 1, exposure: activeDown, rotations: v.rotations, rebound: v.rebound,
	}
	if v.established {
		counts.established = 1
	}
	if v.cause.abnormal() {
		counts.abnormal = 1
	}
	hard := v.established && confirmedTransportFault(v.cause, key) &&
		v.cause.at.After(now.Add(-feedbackWindow)) && !v.cause.at.After(now)
	trusted := hard && v.cause.duringDown && !v.localWritePending
	sampleAt := v.ended
	if hard {
		counts.transportFaults = 1
		sampleAt = v.cause.at
	}
	if activeDown >= feedbackMinLong {
		counts.long, counts.longAbnormal = 1, counts.abnormal
		counts.longExposure, counts.longTransportFaults = activeDown, counts.transportFaults
		if f.canPropose && route.source == "preferred" && (v.cause.kind == endNormal || trusted) {
			counts.qualified, counts.qualifiedFaults, counts.qualifiedExposure = 1, counts.transportFaults, activeDown
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.expireLocked(now)
	h := f.history[key]
	if h == nil {
		if len(f.history) >= feedbackMaxRoutes {
			f.evictOldestLocked(sampleAt)
			if len(f.history) >= feedbackMaxRoutes {
				return
			}
		}
		h = new(feedbackHistory)
		f.history[key] = h
	}
	if trusted && v.cause.at.After(h.lastTrustedFault) {
		h.lastTrustedFault = v.cause.at
	}
	at := sampleAt.Truncate(feedbackBucketWidth)
	b := &h.buckets[bucketIndex(at)]
	if b.at.After(at) {
		return
	}
	if !b.at.Equal(at) {
		*b = feedbackBucket{at: at}
	}
	b.add(counts)
	if sampleAt.After(h.lastSample) {
		h.lastSample = sampleAt
	}
	if counts.qualifiedFaults != 0 && v.cause.at.After(b.lastQualifiedFault) {
		b.lastQualifiedFault = v.cause.at
	}
}

func (f *edgeFeedback) expireLocked(now time.Time) {
	for key, h := range f.history {
		if !h.lastSample.After(now.Add(-feedbackWindow)) {
			delete(f.history, key)
		}
	}
}

func (f *edgeFeedback) evictOldestLocked(before time.Time) {
	var oldest feedbackKey
	for key, h := range f.history {
		if !h.lastSample.After(before) {
			oldest, before = key, h.lastSample
		}
	}
	if oldest.ip.IsValid() {
		delete(f.history, oldest)
	}
}

func confirmedTransportFault(cause sessionCause, key feedbackKey) bool {
	if cause.kind != endTransport || cause.route.ip != key.ip || cause.route.protocol != key.protocol {
		return false
	}
	switch cause.stage {
	case "down_headers", "down_first_ping", "down_frame", "down_rotate_eof", "h3_connection":
	default:
		return false
	}
	switch cause.reason {
	case "tcp_reset":
		return key.protocol == protocolHTTP1 || key.protocol == protocolHTTP2
	case "quic_stateless_reset", "quic_remote_transport_error":
		return key.protocol == protocolHTTP3
	default:
		return false
	}
}

func (f *edgeFeedback) commonLocked(now time.Time) bool {
	var first netip.Addr
	for key, h := range f.history {
		if !h.lastTrustedFault.After(now.Add(-feedbackCommonWindow)) {
			continue
		}
		if first.IsValid() && key.ip != first {
			return true
		}
		first = key.ip
	}
	return false
}

func (t feedbackTotals) degraded(now time.Time) bool {
	return t.qualified >= 8 && t.qualifiedExposure >= 8*time.Minute &&
		t.independentFaults >= 3 &&
		t.qualifiedFaults*4 >= t.qualified &&
		float64(t.qualifiedFaults)/t.qualifiedExposure.Hours() >= 6 &&
		t.lastFault.After(now.Add(-feedbackFaultFreshness))
}

func (h *feedbackHistory) healthy(now time.Time) bool {
	if h == nil || h.lastTrustedFault.After(now.Add(-feedbackWindow)) {
		return false
	}
	t := h.totals(now, time.Time{})
	return t.qualified >= 5 && t.qualifiedExposure >= 5*time.Minute
}

// Review uses the existing full probe rounds, admission and ranked fallbacks.
// It holds the same intent over two rounds and requires fresh business evidence.
func (f *edgeFeedback) review(selection edgeSelection, ranked []edgeResult, results []edgeProbeResult, now time.Time, probeDegraded bool) feedbackAction {
	if f == nil || !f.canPropose {
		return feedbackAction{}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expireLocked(now)
	if probeDegraded || f.commonLocked(now) {
		f.pending, f.action, f.inFlight = feedbackAction{}, feedbackAction{}, nil
		return feedbackAction{}
	}
	if now.Before(f.evidenceAfter.Add(edgeRepeatCooldown)) {
		return feedbackAction{}
	}
	hasProbe := func(ip netip.Addr) bool {
		return slices.ContainsFunc(results, func(r edgeProbeResult) bool {
			return r.ip == ip && r.admitted() && r.tcpRecovered()
		})
	}
	if !selection.ip.IsValid() || !hasProbe(selection.ip) {
		f.pending = feedbackAction{}
		return feedbackAction{}
	}
	old := f.pending
	f.pending = feedbackAction{}
	for _, proto := range []tunnelProtocol{protocolHTTP1, protocolHTTP2, protocolHTTP3} {
		h := f.history[feedbackKey{selection.ip, proto}]
		if h == nil {
			continue
		}
		bad := h.totals(now, f.evidenceAfter)
		if !bad.degraded(now) {
			continue
		}
		for _, candidate := range ranked {
			if candidate.ip == selection.ip || !hasProbe(candidate.ip) {
				continue
			}
			alt := f.history[feedbackKey{candidate.ip, proto}]
			if !alt.healthy(now) {
				continue
			}
			f.pending = feedbackAction{selection: selection, protocol: proto, alternate: candidate.ip, at: now, cutoff: f.evidenceAfter}
			if old.selection != selection || old.protocol != proto || old.alternate != candidate.ip {
				return feedbackAction{}
			}
			if now.Sub(old.at) < edgeRecheckDelay || !bad.lastFault.After(old.at) {
				f.pending = old
				return feedbackAction{}
			}
			f.action, f.pending, f.inFlight = f.pending, feedbackAction{}, nil
			f.evidenceAfter = now.Add(edgeCooldown)
			return f.action
		}
	}
	return feedbackAction{}
}

func (f *edgeFeedback) logAction(action feedbackAction) {
	if !action.alternate.IsValid() {
		return
	}
	behavior := "would_deprioritize"
	if f.mode == "enforce" {
		behavior = "deprioritize"
	}
	log.WithFields(log.Fields{
		"instance": f.instance, "mode": f.mode, "action": behavior,
		"edge_ip": action.selection.ip.String(), "alternative_ip": action.alternate.String(),
		"protocol": action.protocol.String(), "duration_ms": edgeCooldown.Milliseconds(),
	}).Info("httptun edge feedback decision")
}

func (e *edgePreference) beginFeedbackDial(ctx context.Context, base edgeSelection, proto tunnelProtocol) *feedbackDial {
	if e == nil || e.feedback == nil || !e.feedback.canPropose || e.feedback.mode != "enforce" || ctx.Err() != nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	f := e.feedback
	f.mu.Lock()
	defer f.mu.Unlock()
	action := f.action
	if f.inFlight != nil || action.selection != base || action.protocol != proto ||
		ctx.Err() != nil || !e.feedbackUsableLocked(action, time.Now()) {
		return nil
	}
	f.inFlight = &feedbackDial{selection: edgeSelection{ip: action.alternate, generation: base.generation}}
	return f.inFlight
}

// finishFeedbackDial releases only the slot acquired by this dial. An ordinary
// handshake failure withdraws this action while leaving the probe policy alone.
func (e *edgePreference) finishFeedbackDial(dial *feedbackDial, owner context.Context, err error) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	f := e.feedback
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.inFlight != dial {
		return false
	}
	f.inFlight = nil
	action := f.action
	now := time.Now()
	if action.selection != e.current || !now.Before(action.at.Add(edgeCooldown)) ||
		owner.Err() != nil || errors.Is(err, context.Canceled) {
		return false
	}
	if err != nil {
		f.action = feedbackAction{}
		return false
	}
	return e.feedbackUsableLocked(action, now)
}

// Both the preference and feedback locks are held here.
func (e *edgePreference) feedbackUsableLocked(action feedbackAction, now time.Time) bool {
	if e.current != action.selection || e.degraded != 0 || !now.Before(action.at.Add(edgeCooldown)) ||
		now.Before(e.cooldown[action.alternate]) ||
		!slices.ContainsFunc(e.ranked, func(r edgeResult) bool { return r.ip == action.alternate }) {
		return false
	}
	f := e.feedback
	bad := f.history[feedbackKey{action.selection.ip, action.protocol}]
	alt := f.history[feedbackKey{action.alternate, action.protocol}]
	return bad != nil && !f.commonLocked(now) && bad.totals(now, action.cutoff).degraded(now) && alt.healthy(now)
}

func (f *edgeFeedback) run(ctx context.Context) {
	ticker := time.NewTicker(feedbackReportInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f.report(time.Now())
		}
	}
}

func (f *edgeFeedback) report(now time.Time) {
	f.mu.Lock()
	f.expireLocked(now)
	totals := make(map[feedbackKey]feedbackTotals, len(f.history))
	for key, history := range f.history {
		totals[key] = history.totals(now, time.Time{})
	}
	f.mu.Unlock()
	for key, t := range totals {
		if t.sessions == 0 {
			continue
		}
		fields := log.Fields{
			"instance": f.instance, "mode": f.mode, "policy_eligible": f.canPropose,
			"edge_ip": key.ip.String(), "protocol": key.protocol.String(),
			"window_ms": feedbackWindow.Milliseconds(), "samples": t.sessions,
			"established": t.established, "abnormal": t.abnormal,
			"failure_rate":       float64(t.abnormal) / float64(t.sessions),
			"transport_failures": t.transportFaults, "exposure_ms": t.exposure.Milliseconds(),
			"long_samples": t.long, "long_abnormal": t.longAbnormal,
			"long_exposure_ms": t.longExposure.Milliseconds(), "long_transport_failures": t.longTransportFaults,
			"rotations": t.rotations, "rotation_rebound": t.rebound,
			"eligible_long_samples": t.qualified, "eligible_transport_failures": t.qualifiedFaults,
			"eligible_exposure_ms": t.qualifiedExposure.Milliseconds(),
		}
		if t.qualifiedExposure > 0 {
			fields["eligible_failures_per_hour"] = float64(t.qualifiedFaults) / t.qualifiedExposure.Hours()
			fields["eligible_failure_rate"] = float64(t.qualifiedFaults) / float64(t.qualified)
		}
		log.WithFields(fields).Info("httptun edge feedback")
	}
}
