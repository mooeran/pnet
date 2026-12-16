package httptun

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	edgeScanInterval     = 5 * time.Minute
	edgeCooldown         = 3 * time.Minute
	edgeMinGain          = 20 * time.Millisecond
	edgeRecheckDelay     = 30 * time.Second
	edgeFailureWindow    = 15 * time.Minute
	edgeRepeatCooldown   = 10 * time.Minute
	edgeAvailabilityDrop = 0.25
	edgeDegradedRounds   = 2
)

type edgeSelection struct {
	ip         netip.Addr
	generation uint64
}

type sharedDNSKey struct{}

type edgeResult struct {
	ip  netip.Addr
	rtt time.Duration
}

type edgePreference struct {
	host, address, openURL string
	fixed                  []netip.Addr
	ranges                 *edgeRangeSource

	mu           sync.Mutex
	current      edgeSelection
	ranked       []edgeResult
	cooldown     map[netip.Addr]time.Time
	activity     uint64
	active       int
	lastFailure  map[netip.Addr]time.Time
	livePool     []edgePoolEntry
	dead         edgeDeadCache
	round        uint64
	fixedNext    int
	hits         [3]edgeHits
	availability float64
	median       time.Duration
	degraded     int
	quiet        int
	paused       bool
	wake         chan uint64
	onChange     func()
	feedback     *edgeFeedback
	cancel       context.CancelFunc
	wg           sync.WaitGroup
}

func (e *edgePreference) selection() edgeSelection {
	if e == nil {
		return edgeSelection{}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.current
}

func (e *edgePreference) sharedSelection(ctx context.Context) edgeSelection {
	if dns, _ := ctx.Value(sharedDNSKey{}).(bool); dns {
		return edgeSelection{}
	}
	return e.selection()
}

func (e *edgePreference) newSession() edgeSelection {
	if e == nil {
		return edgeSelection{}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.activity++
	if e.paused {
		e.paused = false
		e.wake <- e.activity
	}
	return e.current
}

func (e *edgePreference) setLocked(ip netip.Addr) bool {
	if e.current.ip == ip {
		return false
	}
	e.current = edgeSelection{ip: ip, generation: e.current.generation + 1}
	return true
}

type edgeRecheck struct {
	best, control netip.Addr
}

func (r edgeRecheck) candidates(current netip.Addr) []netip.Addr {
	return []netip.Addr{current, r.best, r.control}
}

func edgeBatchQuality(batch edgeBatch, results []edgeProbeResult) (common bool, total int, scores []time.Duration) {
	slow := 0
	for _, r := range results {
		if !batch.verified[r.ip] || r.admissionRejected() {
			continue
		}
		total++
		if r.tcpTimeout() || (r.tcpErr == nil && r.tcp >= edgeSlowTCP) {
			slow++
		}
		if r.admitted() {
			scores = append(scores, r.score())
		}
	}
	return slow >= 3 && slow*2 >= total, total, scores
}

func (e *edgePreference) trackQualityLocked(common bool, total int, scores []time.Duration) {
	if total == 0 {
		e.degraded = 0
		return
	}
	slices.Sort(scores)
	var median time.Duration
	if len(scores) != 0 {
		mid := len(scores) / 2
		median = scores[mid]
		if len(scores)%2 == 0 {
			median = scores[mid-1] + (median-scores[mid-1])/2
		}
	}
	availability := float64(len(scores)) / float64(total)
	if common || e.degraded < edgeDegradedRounds && (e.availability-availability >= edgeAvailabilityDrop ||
		(e.median > 0 && median-e.median >= max(edgeMinGain, e.median/4))) {
		e.degraded = min(e.degraded+1, edgeDegradedRounds)
		return
	}
	e.degraded, e.availability, e.median = 0, availability, median
}

func (e *edgePreference) update(selection edgeSelection, batch edgeBatch, results []edgeProbeResult, now time.Time, recheck edgeRecheck) edgeRecheck {
	common, total, scores := edgeBatchQuality(batch, results)
	e.mu.Lock()
	e.learnLocked(batch, results, common, now)
	if !recheck.best.IsValid() {
		e.trackQualityLocked(common, total, scores)
	}
	hits := e.hits
	var next edgeRecheck
	var action feedbackAction
	changed := false
	if !common && e.current == selection {
		next, changed = e.applyLocked(batch, results, now, recheck)
	}
	if common || (!recheck.best.IsValid() && e.current == selection) {
		action = e.feedback.review(e.current, e.ranked, results, now, common || e.degraded != 0)
	}
	e.mu.Unlock()
	if changed {
		e.onChange()
	}
	if action.alternate.IsValid() {
		e.feedback.logAction(action)
	}
	if log.IsLevelEnabled(log.DebugLevel) {
		for _, r := range results {
			log.WithFields(log.Fields{
				"ip": r.ip, "tcp": r.tcp, "tls": r.tls, "head_wait": r.head,
				"tcp_error": ioReason(r.tcpErr), "tls_error": ioReason(r.tlsErr), "head_error": ioReason(r.headErr), "status": r.status,
				"common": common, "recheck": recheck.best.IsValid(),
			}).Debug("httptun edge probe")
		}
		log.WithFields(log.Fields{
			"low_attempts": hits[edgeLow].attempts, "low_tcp": hits[edgeLow].tcp, "low_405": hits[edgeLow].admitted,
			"random_attempts": hits[edgeRandom].attempts, "random_tcp": hits[edgeRandom].tcp, "random_405": hits[edgeRandom].admitted,
		}).Debug("httptun edge exploration totals")
	}
	return next
}

func (e *edgePreference) applyLocked(batch edgeBatch, results []edgeProbeResult, now time.Time, recheck edgeRecheck) (edgeRecheck, bool) {
	for ip, until := range e.cooldown {
		if !now.Before(until) {
			delete(e.cooldown, ip)
		}
	}
	for ip, failed := range e.lastFailure {
		if now.Sub(failed) >= edgeFailureWindow {
			delete(e.lastFailure, ip)
		}
	}
	// Keep fresh first-batch fallbacks that were outside the recheck.
	if recheck.best.IsValid() {
		e.ranked = slices.DeleteFunc(e.ranked, func(r edgeResult) bool { return slices.Contains(batch.ips, r.ip) })
	} else {
		e.ranked = e.ranked[:0]
	}
	var current, best, control edgeProbeResult
	for _, r := range results {
		switch r.ip {
		case e.current.ip:
			current = r
		case recheck.best:
			best = r
		case recheck.control:
			control = r
		}
		if r.admitted() && !now.Before(e.cooldown[r.ip]) {
			e.ranked = append(e.ranked, edgeResult{r.ip, r.score()})
		}
	}
	slices.SortStableFunc(e.ranked, func(a, b edgeResult) int { return cmp.Compare(a.rtt, b.rtt) })
	if recheck.best.IsValid() {
		if best.tcpRecovered() && best.admitted() && control.tcpRecovered() && edgeWouldSwitch(current, best) && !now.Before(e.cooldown[best.ip]) {
			return edgeRecheck{}, e.setLocked(best.ip)
		}
		return edgeRecheck{}, false
	}
	if !e.current.ip.IsValid() {
		first := e.bestLocked(now)
		return edgeRecheck{}, first.ip.IsValid() && e.setLocked(first.ip)
	}
	for _, r := range results {
		if r.ip == e.current.ip || !r.tcpRecovered() || !r.admitted() || now.Before(e.cooldown[r.ip]) {
			continue
		}
		if !best.ip.IsValid() || r.score() < best.score() {
			best = r
		}
	}
	if !best.ip.IsValid() || !edgeWouldSwitch(current, best) {
		return edgeRecheck{}, false
	}
	// Prefer a verified control with a fresh successful probe.
	for _, r := range e.ranked {
		if r.ip != e.current.ip && r.ip != best.ip && batch.verified[r.ip] {
			return edgeRecheck{best: best.ip, control: r.ip}, false
		}
	}
	for _, ip := range batch.ips {
		if ip != e.current.ip && ip != best.ip && batch.verified[ip] {
			return edgeRecheck{best: best.ip, control: ip}, false
		}
	}
	return edgeRecheck{}, false
}

func (r edgeProbeResult) tcpRecovered() bool {
	return r.ip.IsValid() && r.tcpErr == nil && r.tcp < edgeSlowTCP
}

func edgeWouldSwitch(current, best edgeProbeResult) bool {
	return !current.ip.IsValid() || !current.admitted() ||
		(current.tcp >= edgeSlowTCP && best.tcp <= current.tcp-edgeMinGain) ||
		best.score() <= current.score()-edgeMinGain
}

func (e *edgePreference) bestLocked(now time.Time) edgeResult {
	for _, result := range e.ranked {
		if !now.Before(e.cooldown[result.ip]) {
			return result
		}
	}
	return edgeResult{}
}

func (e *edgePreference) failed(selection edgeSelection, err error, owner context.Context) {
	if !selection.ip.IsValid() || err == nil || errors.Is(err, context.Canceled) || owner.Err() != nil {
		return
	}
	now := time.Now()
	e.mu.Lock()
	if e.current != selection {
		e.mu.Unlock()
		return
	}
	if e.lastFailure == nil {
		e.lastFailure = make(map[netip.Addr]time.Time)
	}
	cooldown := edgeCooldown
	if previous, ok := e.lastFailure[selection.ip]; ok && now.Sub(previous) < edgeFailureWindow {
		cooldown = edgeRepeatCooldown
	}
	e.lastFailure[selection.ip] = now
	e.cooldown[selection.ip] = now.Add(cooldown)
	for i := range e.livePool {
		if e.livePool[i].ip == selection.ip {
			e.livePool[i].healthy = false
			break
		}
	}
	e.ranked = slices.DeleteFunc(e.ranked, func(result edgeResult) bool { return result.ip == selection.ip })
	e.setLocked(e.bestLocked(now).ip)
	e.mu.Unlock()
	e.onChange()
}

func (e *edgePreference) dialAddress(addr string, selection edgeSelection) (string, edgeSelection) {
	if selection.ip.IsValid() {
		host, port, err := net.SplitHostPort(addr)
		if err == nil && strings.EqualFold(host, e.host) {
			return net.JoinHostPort(selection.ip.String(), port), selection
		}
	}
	return addr, edgeSelection{}
}

func (e *edgePreference) pause(previous *uint64) bool {
	e.mu.Lock()
	if e.active > 0 || *previous != e.activity {
		e.quiet = 0
		*previous = e.activity
	} else {
		e.quiet++
	}
	if e.quiet < 2 {
		e.mu.Unlock()
		return false
	}
	e.quiet = 0
	e.paused = true
	e.ranked = nil
	changed := e.setLocked(netip.Addr{})
	e.mu.Unlock()
	if changed {
		e.onChange()
	}
	return true
}

func (e *edgePreference) run(ctx context.Context, tlsConfig *tls.Config) {
	ticks := time.NewTicker(edgeScanInterval)
	defer ticks.Stop()
	var ranges []netip.Prefix
	if len(e.fixed) == 0 {
		ranges = e.ranges.get(ctx)
	}
	var previous uint64
	for ctx.Err() == nil {
		dnsCtx, cancel := context.WithTimeout(ctx, edgeProbeTimeout)
		ips, _ := net.DefaultResolver.LookupNetIP(dnsCtx, "ip4", e.host)
		cancel()
		selection, batch := e.plan(ranges, ips, time.Now())
		e.scan(ctx, selection, batch, func(ips []netip.Addr) []edgeProbeResult {
			return e.probe(ctx, tlsConfig, ips)
		})
		select {
		case <-ctx.Done():
			return
		case <-ticks.C:
			if e.pause(&previous) {
				ticks.Stop()
				select {
				case <-ctx.Done():
					return
				case previous = <-e.wake:
					ticks.Reset(edgeScanInterval)
				}
			}
		}
	}
}

func (e *edgePreference) scan(ctx context.Context, selection edgeSelection, batch edgeBatch, probe func([]netip.Addr) []edgeProbeResult) {
	results := probe(batch.ips)
	if ctx.Err() != nil {
		return
	}
	intent := e.update(selection, batch, results, time.Now(), edgeRecheck{})
	if !intent.best.IsValid() {
		return
	}
	timer := time.NewTimer(edgeRecheckDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	e.mu.Lock()
	if e.current != selection {
		e.mu.Unlock()
		return
	}
	recheck := edgeBatch{
		ips: intent.candidates(selection.ip), samples: make([]edgeSample, 3),
		verified: e.verifiedLocked(),
	}
	// The first HEAD success is evidence even if the candidate missed the pool cutoff.
	recheck.verified[intent.best] = true
	e.mu.Unlock()
	results = probe(recheck.ips)
	if ctx.Err() == nil {
		e.update(selection, recheck, results, time.Now(), intent)
	}
}
