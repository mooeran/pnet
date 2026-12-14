package httptun

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func testEdge() *edgePreference {
	return &edgePreference{
		cooldown: make(map[netip.Addr]time.Time), wake: make(chan uint64, 1), onChange: func() {},
	}
}

func seedEdge(e *edgePreference, ranked ...edgeResult) {
	e.mu.Lock()
	e.ranked = ranked
	changed := e.setLocked(ranked[0].ip)
	e.mu.Unlock()
	if changed {
		e.onChange()
	}
}

func edgeIP(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, byte(i), 1}) }

func edgeOK(ip netip.Addr, millis int) edgeProbeResult {
	return edgeProbeResult{ip: ip, tcp: time.Duration(millis) * time.Millisecond, status: http.StatusMethodNotAllowed}
}

func testEdgeBatch(e *edgePreference, results []edgeProbeResult) edgeBatch {
	batch := edgeBatch{verified: e.verifiedLocked(), samples: make([]edgeSample, len(results))}
	for _, r := range results {
		batch.ips = append(batch.ips, r.ip)
	}
	return batch
}

func testEdgeUpdate(e *edgePreference, now time.Time, results ...edgeProbeResult) edgeRecheck {
	return e.update(e.selection(), testEdgeBatch(e, results), results, now, edgeRecheck{})
}

func confirmEdge(t *testing.T, e *edgePreference, now time.Time, results ...edgeProbeResult) {
	t.Helper()
	intent := testEdgeUpdate(e, now, results...)
	if !intent.best.IsValid() {
		t.Fatal("expected a quality recheck")
	}
	e.update(e.selection(), testEdgeBatch(e, results), results, now.Add(edgeRecheckDelay), intent)
}

func TestEdgeCommonMode(t *testing.T) {
	now := time.Now()
	e := testEdge()
	var initial []edgeProbeResult
	for i := 1; i <= 5; i++ {
		initial = append(initial, edgeOK(edgeIP(i), 20+i))
	}
	testEdgeUpdate(e, now, initial...)
	before := e.selection()
	results := []edgeProbeResult{
		{ip: edgeIP(1), tcpErr: context.DeadlineExceeded},
		edgeOK(edgeIP(2), 1000),
		{ip: edgeIP(3), tcpErr: context.DeadlineExceeded},
		edgeOK(edgeIP(4), 10),
		{ip: edgeIP(5), tcp: time.Second, status: http.StatusForbidden},
		edgeOK(edgeIP(6), 11),
		{ip: edgeIP(7), tcpErr: context.DeadlineExceeded},
	}
	batch := testEdgeBatch(e, results)
	batch.samples[5], batch.samples[6] = edgeLow, edgeRandom
	common, total, _ := edgeBatchQuality(batch, results)
	if !common || total != 4 {
		t.Fatalf("common=%v denominator=%d, want true and 4", common, total)
	}
	intent := e.update(before, batch, results, now, edgeRecheck{})
	if intent.best.IsValid() || e.selection() != before || len(e.cooldown) != 0 || len(e.dead.ips) != 0 {
		t.Fatalf("common batch changed routing: intent=%v selection=%v cooldown=%v dead=%v", intent, e.selection(), e.cooldown, e.dead.ips)
	}
	old := slices.IndexFunc(e.livePool, func(p edgePoolEntry) bool { return p.ip == edgeIP(2) })
	newIP := slices.IndexFunc(e.livePool, func(p edgePoolEntry) bool { return p.ip == edgeIP(6) })
	if old < 0 || e.livePool[old].score != 22*time.Millisecond || newIP < 0 || !e.livePool[newIP].healthy {
		t.Fatalf("common batch lost evidence or learned burst latency: %+v", e.livePool)
	}
	if e.hits[edgeLow] != (edgeHits{1, 1, 1}) || e.hits[edgeRandom] != (edgeHits{1, 0, 0}) {
		t.Fatalf("exploration counters = %v", e.hits)
	}

	// A certificate error after a slow TCP handshake is excluded as well.
	batch.verified[edgeIP(8)] = true
	results = append(results, edgeProbeResult{ip: edgeIP(8), tcp: time.Second, tlsErr: &tls.CertificateVerificationError{Err: errors.New("bad cert")}})
	for i := 9; i <= 11; i++ {
		batch.verified[edgeIP(i)] = true
		results = append(results, edgeOK(edgeIP(i), 30))
		common, total, _ = edgeBatchQuality(batch, results)
		if common != (total <= 6) || total != i-4 {
			t.Fatalf("three slow TCPs out of %d: common=%v", total, common)
		}
	}
	results[2] = edgeOK(edgeIP(3), 40)
	results = results[:6]
	if common, _, _ := edgeBatchQuality(batch, results); common {
		t.Fatal("classified two slow TCPs as common mode")
	}
}

func TestEdgeRecheckGatesAndBudget(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func([]edgeProbeResult)
		want int
	}{
		{"confirmed", func([]edgeProbeResult) {}, 2},
		{"current recovered", func(r []edgeProbeResult) { r[0] = edgeOK(edgeIP(1), 30) }, 1},
		{"best still slow", func(r []edgeProbeResult) { r[1].tcp = time.Second }, 1},
		{"control still slow", func(r []edgeProbeResult) { r[2].tcp = time.Second }, 1},
		{"best lost 405", func(r []edgeProbeResult) { r[1].status = 403 }, 1},
		{"control TCP recovered", func(r []edgeProbeResult) { r[2].status = 403 }, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := testEdge()
				now := time.Now()
				testEdgeUpdate(e, now, edgeOK(edgeIP(1), 30), edgeOK(edgeIP(2), 50), edgeOK(edgeIP(3), 60))
				ranges := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
				selection, batch := e.plan(ranges, []netip.Addr{edgeIP(4)}, now)
				calls := 0
				e.scan(t.Context(), selection, batch, func(ips []netip.Addr) []edgeProbeResult {
					calls++
					if calls == 1 {
						if len(ips) > 8 {
							t.Fatalf("first batch = %v", ips)
						}
						results := make([]edgeProbeResult, len(ips))
						for i, ip := range ips {
							ms := 100
							switch ip {
							case edgeIP(1):
								ms = 150
							case edgeIP(2):
								ms = 25
							case edgeIP(3):
								ms = 40
							}
							results[i] = edgeOK(ip, ms)
						}
						return results
					}
					if elapsed := time.Since(now); elapsed != 30*time.Second {
						t.Fatalf("recheck delay = %v", elapsed)
					}
					if !slices.Equal(ips, []netip.Addr{edgeIP(1), edgeIP(2), edgeIP(3)}) || e.selection() != selection {
						t.Fatalf("recheck candidates %v current %v", ips, e.selection())
					}
					results := []edgeProbeResult{edgeOK(ips[0], 100), edgeOK(ips[1], 25), edgeOK(ips[2], 45)}
					tt.edit(results)
					return results
				})
				if calls != 2 || e.selection().ip != edgeIP(tt.want) {
					t.Fatalf("calls=%d selected=%v, want %v", calls, e.selection(), edgeIP(tt.want))
				}
				if !slices.ContainsFunc(e.ranked, func(r edgeResult) bool { return r.ip == edgeIP(4) }) {
					t.Fatal("recheck lost first-batch evidence for an unprobed fallback")
				}
			})
		})
	}
}

func TestEdgeMissingCurrentDropsLuckyRTT(t *testing.T) {
	e, now := testEdge(), time.Now()
	testEdgeUpdate(e, now, edgeOK(edgeIP(1), 1), edgeOK(edgeIP(2), 30), edgeOK(edgeIP(3), 40))
	first := testEdgeUpdate(e, now, edgeOK(edgeIP(2), 30), edgeOK(edgeIP(3), 40))
	if first.best != edgeIP(2) || e.selection().ip != edgeIP(1) {
		t.Fatalf("missing current: intent=%v current=%v", first, e.selection())
	}
	results := []edgeProbeResult{
		{ip: edgeIP(1), tcpErr: errors.New("refused")}, edgeOK(edgeIP(2), 30), edgeOK(edgeIP(3), 40),
	}
	e.update(e.selection(), testEdgeBatch(e, results), results, now.Add(edgeRecheckDelay), first)
	if e.selection().ip != edgeIP(2) {
		t.Fatal("stale lucky RTT blocked the confirmed switch")
	}
}

func TestEdgeFailedRemovesOldRankAndBacksOff(t *testing.T) {
	e := testEdge()
	now := time.Now()
	a, b := edgeIP(1), edgeIP(2)
	seedEdge(e, edgeResult{a, time.Millisecond}, edgeResult{b, 2 * time.Millisecond})
	fail := func() { e.failed(e.selection(), errors.New("dial"), t.Context()) }
	fail()
	if e.selection().ip != b || slices.ContainsFunc(e.ranked, func(r edgeResult) bool { return r.ip == a }) ||
		time.Until(e.cooldown[a]) > edgeCooldown || time.Until(e.cooldown[a]) < edgeCooldown-time.Second {
		t.Fatalf("failed edge remained eligible: selection=%v ranked=%v cooldown=%v", e.selection(), e.ranked, e.cooldown)
	}
	e.cooldown[a] = now.Add(-time.Second)
	fail()
	if e.selection().ip.IsValid() {
		t.Fatal("expired cooldown resurrected an untested edge")
	}
	// Only a fresh successful scan can restore A after its cooldown.
	testEdgeUpdate(e, now.Add(4*time.Minute), edgeOK(a, 30))
	if e.selection().ip != a {
		t.Fatal("fresh 405 did not requalify A")
	}
	fail()
	if left := time.Until(e.cooldown[a]); left > edgeRepeatCooldown || left < edgeRepeatCooldown-time.Second {
		t.Fatalf("second failure cooldown = %v", left)
	}
}

func TestEdgeDeadCacheTimeoutTTLAndLRU(t *testing.T) {
	e, now := testEdge(), time.Now()
	dead, neighbor := edgeIP(1), netip.MustParseAddr("192.0.1.2")
	results := []edgeProbeResult{
		{ip: dead, tcpErr: context.DeadlineExceeded},
		{ip: neighbor, tcpErr: errors.New("refused")},
		{ip: edgeIP(2), tlsErr: context.DeadlineExceeded},
	}
	testEdgeUpdate(e, now, results...)
	if !e.dead.contains(dead, now) || len(e.dead.ips) != 1 {
		t.Fatalf("negative cache should contain only TCP timeout: %v", e.dead.ips)
	}
	ranges := []netip.Prefix{netip.PrefixFrom(dead, 32), netip.PrefixFrom(neighbor, 32)}
	_, batch := e.plan(ranges, nil, now.Add(edgeDeadTTL-time.Second))
	if !slices.Equal(batch.ips, []netip.Addr{neighbor}) {
		t.Fatalf("cached IP was sampled or its /24 was excluded: %v", batch.ips)
	}
	_, batch = e.plan(ranges, nil, now.Add(edgeDeadTTL))
	if !slices.Contains(batch.ips, dead) {
		t.Fatal("expired IP was not sampled")
	}
	for i := 0; i < edgeDeadCapacity; i++ {
		e.dead.add(edgeIP(i), now)
	}
	if !e.dead.contains(edgeIP(0), now) {
		t.Fatal("missing cache hit")
	}
	e.dead.add(neighbor, now)
	if e.dead.contains(edgeIP(1), now) || !e.dead.contains(edgeIP(0), now) || len(e.dead.ips) != edgeDeadCapacity {
		t.Fatal("cache did not evict the least recently used IP at capacity")
	}
}

func TestEdgeSampleLowOffset(t *testing.T) {
	for _, cidr := range []string{"104.16.0.0/13", "192.0.2.0/24", "192.0.2.8/32"} {
		t.Run(cidr, func(t *testing.T) {
			prefix := netip.MustParsePrefix(cidr)
			hosts := make(map[byte]bool)
			subnets := make(map[netip.Prefix]bool)
			for range 128 {
				ip := sampleEdgeIP(prefix, true)
				if !prefix.Contains(ip) || ip.As4()[3] < 1 || ip.As4()[3] > 8 {
					t.Fatalf("invalid low-offset sample %v", ip)
				}
				hosts[ip.As4()[3]] = true
				subnets[netip.PrefixFrom(ip, 24).Masked()] = true
			}
			if prefix.Bits() <= 24 && len(hosts) < 2 || prefix.Bits() < 24 && len(subnets) < 2 {
				t.Fatalf("sampler did not vary hosts or subnets: hosts=%v subnets=%d", hosts, len(subnets))
			}
		})
	}
}

func TestEdgePoolTTLAndSubnet(t *testing.T) {
	for _, byRound := range []bool{true, false} {
		t.Run(fmt.Sprint("byRound=", byRound), func(t *testing.T) {
			e, now := testEdge(), time.Now()
			var results []edgeProbeResult
			for i := 1; i <= 7; i++ {
				results = append(results, edgeOK(edgeIP(i), 10*i))
			}
			replacement := netip.MustParseAddr("192.0.3.2")
			results = append(results, edgeOK(replacement, 25))
			testEdgeUpdate(e, now, results...)
			got := func() []netip.Addr {
				var ips []netip.Addr
				for _, p := range e.livePool {
					ips = append(ips, p.ip)
				}
				return ips
			}
			if !slices.Equal(got(), []netip.Addr{edgeIP(1), edgeIP(2), replacement, edgeIP(4), edgeIP(5), edgeIP(6)}) {
				t.Fatalf("pool does not enforce diversity and capacity: %v", got())
			}
			if byRound {
				e.round = edgePoolRounds - 2
			} else {
				now = now.Add(edgePoolTTL - time.Second)
			}
			e.plan(nil, nil, now)
			if len(e.livePool) != edgePoolSize {
				t.Fatalf("pool expired early: %v", got())
			}
			e.plan(nil, nil, now.Add(time.Second))
			if !slices.Equal(got(), []netip.Addr{edgeIP(1), edgeIP(2)}) {
				t.Fatalf("TTL did not release four tail entries: %v", got())
			}
			testEdgeUpdate(e, now.Add(time.Second), edgeOK(edgeIP(8), 300))
			if !slices.Contains(got(), edgeIP(8)) {
				t.Fatal("new validated address could not use an expired slot")
			}
		})
	}
}

func TestEdgeExplorationTriggersAndCandidatePriority(t *testing.T) {
	ranges := []netip.Prefix{netip.MustParsePrefix("104.16.0.0/13")}
	dns := []netip.Addr{edgeIP(10), edgeIP(11), edgeIP(12), edgeIP(13), edgeIP(14), edgeIP(15)}
	count := func(batch edgeBatch, sample edgeSample) int {
		return len(slices.DeleteFunc(slices.Clone(batch.samples), func(s edgeSample) bool { return s != sample }))
	}
	for _, reason := range []string{"availability", "median"} {
		t.Run(reason, func(t *testing.T) {
			e, now := testEdge(), time.Now()
			check := func(want int) {
				t.Helper()
				_, batch := e.plan(ranges, dns, now)
				if count(batch, edgeLow) != want/2 || count(batch, edgeRandom) != want/2 || len(batch.ips) > 8 {
					t.Fatalf("wanted %d exploration slots, batch=%+v", want, batch)
				}
				if e.current.ip.IsValid() && batch.ips[0] != e.current.ip {
					t.Fatalf("current did not take first slot: %v", batch.ips)
				}
			}
			testEdgeUpdate(e, now, edgeOK(edgeIP(1), 10), edgeOK(edgeIP(2), 15), edgeOK(edgeIP(3), 20))
			check(4)
			good := []edgeProbeResult{
				edgeOK(edgeIP(1), 20), edgeOK(edgeIP(2), 25), edgeOK(edgeIP(3), 30),
				edgeOK(edgeIP(4), 35), edgeOK(edgeIP(5), 40),
			}
			testEdgeUpdate(e, now, good...)
			check(2)
			worse := slices.Clone(good)
			if reason == "availability" {
				worse[0] = edgeProbeResult{ip: worse[0].ip, tcpErr: errors.New("refused")}
				worse[1] = edgeProbeResult{ip: worse[1].ip, tcpErr: errors.New("refused")}
			} else {
				for i := range worse {
					worse[i].tcp += 50 * time.Millisecond
				}
			}
			testEdgeUpdate(e, now, worse...)
			check(2)
			testEdgeUpdate(e, now, worse...)
			check(4)
			testEdgeUpdate(e, now, good...)
			check(2)
		})
	}
	e := testEdge()
	e.fixed = []netip.Addr{edgeIP(1), edgeIP(2), edgeIP(3), edgeIP(4), edgeIP(5), edgeIP(6), edgeIP(7), edgeIP(8)}
	now := time.Now()
	var seen []netip.Addr
	for range 8 {
		_, batch := e.plan(ranges, dns, now)
		if len(batch.ips) != 8 || count(batch, edgeKnown) != 8 || !slices.ContainsFunc(batch.ips, func(ip netip.Addr) bool { return slices.Contains(dns, ip) }) {
			t.Fatalf("fixed candidates failed to leave a DNS slot: %v", batch.ips)
		}
		seen = append(seen, batch.ips...)
	}
	for _, ip := range e.fixed {
		if !slices.Contains(seen, ip) {
			t.Fatalf("fixed IP %v starved under round budget", ip)
		}
	}
}

func TestEdgeProbeTrafficEstimate(t *testing.T) {
	// Calibrate with the reported production round, assuming 8 live/24 dead
	// candidates, 5 HEAD finalists and rounded wire costs for HEAD and SYNs.
	const (
		baselinePerMinute = 19000
		oldTLS            = 8 + 5
		oldHead           = 5
		oldDead           = 24
		headBytes         = 1000
		timeoutBytes      = 180
	)
	minutes := int(edgeScanInterval / time.Minute)
	baseline := baselinePerMinute * minutes
	tlsBytes := (baseline - oldHead*headBytes - oldDead*timeoutBytes) / oldTLS
	usual := edgeFirstBudget * (tlsBytes + headBytes)
	withRecheck := (edgeFirstBudget + 3) * (tlsBytes + headBytes)
	t.Logf("calibrated estimate: TLS %d B, HEAD %d B, timeout %d B", tlsBytes, headBytes, timeoutBytes)
	t.Logf("old %d B/round (%d B/min), new all-live %d B/round (%d B/min), with recheck %d B/round (%d B/min)",
		baseline, baseline/minutes, usual, usual/minutes, withRecheck, withRecheck/minutes)
	if withRecheck >= baseline {
		t.Fatal("estimated traffic exceeds the production baseline")
	}
}
