package httptun

import (
	"cmp"
	"container/list"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"
)

const (
	edgePoolSize      = 6
	edgeProtected     = 2
	edgePoolRounds    = 24
	edgePoolTTL       = 2 * time.Hour
	edgeFirstBudget   = 8
	edgeExplore       = 2
	edgeExploreMore   = 4
	edgeHealthyMin    = 3
	edgeDeadTTL       = time.Hour
	edgeDeadCapacity  = 256
	edgeUnknownScore  = time.Duration(1<<63 - 1)
	edgeDrawsPerRange = 4
)

type edgePoolEntry struct {
	ip      netip.Addr
	added   time.Time
	round   uint64
	score   time.Duration
	healthy bool
}

type edgeSample uint8

const (
	edgeKnown edgeSample = iota
	edgeLow
	edgeRandom
)

type edgeBatch struct {
	ips      []netip.Addr
	samples  []edgeSample
	verified map[netip.Addr]bool
}

type edgeHits struct {
	attempts, tcp, admitted uint64
}

type edgeDeadEntry struct {
	ip    netip.Addr
	until time.Time
}

type edgeDeadCache struct {
	ips map[netip.Addr]*list.Element
	lru list.List
}

func (c *edgeDeadCache) remove(el *list.Element) {
	delete(c.ips, el.Value.(edgeDeadEntry).ip)
	c.lru.Remove(el)
}

func (c *edgeDeadCache) contains(ip netip.Addr, now time.Time) bool {
	el := c.ips[ip]
	if el == nil {
		return false
	}
	if !now.Before(el.Value.(edgeDeadEntry).until) {
		c.remove(el)
		return false
	}
	c.lru.MoveToFront(el)
	return true
}

func (c *edgeDeadCache) add(ip netip.Addr, now time.Time) {
	if c.ips == nil {
		c.ips = make(map[netip.Addr]*list.Element)
	}
	if el := c.ips[ip]; el != nil {
		c.remove(el)
	}
	c.ips[ip] = c.lru.PushFront(edgeDeadEntry{ip: ip, until: now.Add(edgeDeadTTL)})
	if len(c.ips) > edgeDeadCapacity {
		c.remove(c.lru.Back())
	}
}

func (e *edgePreference) verifiedLocked() map[netip.Addr]bool {
	verified := make(map[netip.Addr]bool)
	if e.current.ip.IsValid() {
		verified[e.current.ip] = true
	}
	for _, entry := range e.livePool {
		verified[entry.ip] = true
	}
	for _, result := range e.ranked {
		verified[result.ip] = true
	}
	return verified
}

func (e *edgePreference) plan(ranges []netip.Prefix, dns []netip.Addr, now time.Time) (edgeSelection, edgeBatch) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.round++
	for i := len(e.livePool) - 1; i >= edgeProtected; i-- {
		entry := e.livePool[i]
		if e.round-entry.round >= edgePoolRounds || !now.Before(entry.added.Add(edgePoolTTL)) {
			e.livePool = slices.Delete(e.livePool, i, i+1)
		}
	}

	batch := edgeBatch{verified: e.verifiedLocked()}
	healthy := 0
	var backups []netip.Addr
	for _, entry := range e.livePool {
		if entry.ip == e.current.ip || now.Before(e.cooldown[entry.ip]) {
			continue
		}
		backups = append(backups, entry.ip)
		if entry.healthy {
			healthy++
		}
	}
	explore := 0
	if len(ranges) > 0 && len(e.fixed) == 0 {
		explore = edgeExplore
		if healthy < edgeHealthyMin || e.degraded >= edgeDegradedRounds {
			explore = edgeExploreMore
		}
	}
	add := func(ip netip.Addr, sample edgeSample) bool {
		if !ip.Is4() || slices.Contains(batch.ips, ip) || now.Before(e.cooldown[ip]) {
			return false
		}
		batch.ips = append(batch.ips, ip)
		batch.samples = append(batch.samples, sample)
		return true
	}
	add(e.current.ip, edgeKnown)
	knownLimit := edgeFirstBudget - explore
	fixedLimit := knownLimit
	if slices.ContainsFunc(dns, func(ip netip.Addr) bool {
		return ip.Is4() && !slices.Contains(e.fixed, ip) && ip != e.current.ip && !now.Before(e.cooldown[ip])
	}) {
		fixedLimit--
	}
	for i := range e.fixed {
		if len(batch.ips) >= fixedLimit {
			break
		}
		add(e.fixed[(e.fixedNext+i)%len(e.fixed)], edgeKnown)
	}
	if len(e.fixed) > 0 {
		e.fixedNext = (e.fixedNext + 1) % len(e.fixed)
	}
	dnsLimit := knownLimit
	if len(e.fixed) == 0 {
		// Leave room for learned addresses even when the resolver returns a long list.
		dnsLimit = max(len(batch.ips)+1, knownLimit-len(backups))
	}
	for i := range dns {
		if len(batch.ips) >= dnsLimit {
			break
		}
		add(dns[(e.round-1+uint64(i))%uint64(len(dns))], edgeKnown)
	}
	for i := range backups {
		if len(batch.ips) >= knownLimit {
			break
		}
		// Rotate when the pool is larger than the remaining budget.
		add(backups[(e.round-1+uint64(i))%uint64(len(backups))], edgeKnown)
	}
	// Bounded draws keep exhausted or small ranges from blocking a scan.
	for slot := range explore {
		sample := edgeLow
		if slot%2 == 1 {
			sample = edgeRandom
		}
		for _, i := range rand.Perm(len(ranges)) {
			chosen := false
			for range edgeDrawsPerRange {
				ip := sampleEdgeIP(ranges[i], sample == edgeLow)
				if batch.verified[ip] || e.dead.contains(ip, now) {
					continue
				}
				if add(ip, sample) {
					chosen = true
					break
				}
			}
			if chosen {
				break
			}
		}
	}
	return e.current, batch
}

func (e *edgePreference) learnLocked(batch edgeBatch, results []edgeProbeResult, common bool, now time.Time) {
	for i, r := range results {
		if batch.samples[i] != edgeKnown {
			hits := &e.hits[batch.samples[i]]
			hits.attempts++
			if r.tcpErr == nil {
				hits.tcp++
			}
			if r.admitted() {
				hits.admitted++
			}
		}
		if !common && r.tcpTimeout() {
			e.dead.add(r.ip, now)
		}
		if !r.admitted() {
			if !common {
				for i := range e.livePool {
					if e.livePool[i].ip == r.ip {
						e.livePool[i].healthy = false
					}
				}
			}
			continue
		}
		if el := e.dead.ips[r.ip]; el != nil {
			e.dead.remove(el)
		}
		subnet := netip.PrefixFrom(r.ip, 24).Masked()
		i := slices.IndexFunc(e.livePool, func(entry edgePoolEntry) bool { return subnet.Contains(entry.ip) })
		entry := edgePoolEntry{ip: r.ip, added: now, round: e.round, healthy: r.tcp < edgeSlowTCP}
		if common {
			// Keep positive evidence without learning a latency from a burst.
			entry.score = edgeUnknownScore
		} else {
			entry.score = r.score()
		}
		switch {
		case i == -1:
			e.livePool = append(e.livePool, entry)
		case e.livePool[i].ip == r.ip:
			old := &e.livePool[i]
			if !common || entry.healthy {
				old.healthy = entry.healthy
			}
			if !common {
				if old.score == edgeUnknownScore {
					old.score = entry.score
				} else {
					old.score += (entry.score - old.score) / 4
				}
			}
		case compareEdgePoolEntries(entry, e.livePool[i]) < 0:
			e.livePool[i] = entry
		}
	}
	slices.SortStableFunc(e.livePool, compareEdgePoolEntries)
	if len(e.livePool) > edgePoolSize {
		e.livePool = slices.Delete(e.livePool, edgePoolSize, len(e.livePool))
	}
}

func compareEdgePoolEntries(a, b edgePoolEntry) int {
	if a.healthy != b.healthy {
		if a.healthy {
			return -1
		}
		return 1
	}
	return cmp.Compare(a.score, b.score)
}
