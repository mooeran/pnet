package httptun

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	edgeScanInterval = 5 * time.Minute
	edgeCooldown     = 3 * time.Minute
	edgeMinGain      = 20 * time.Millisecond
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

	mu       sync.Mutex
	current  edgeSelection
	rtt      time.Duration
	ranked   []edgeResult
	cooldown map[netip.Addr]time.Time
	activity uint64
	quiet    int
	paused   bool
	wake     chan uint64
	onChange func()
	cancel   context.CancelFunc
	wg       sync.WaitGroup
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

func (e *edgePreference) setLocked(result edgeResult) bool {
	e.rtt = result.rtt
	if e.current.ip == result.ip {
		return false
	}
	e.current = edgeSelection{ip: result.ip, generation: e.current.generation + 1}
	return true
}

func (e *edgePreference) update(results []edgeResult, now time.Time) {
	e.mu.Lock()
	e.ranked = results
	for ip, until := range e.cooldown {
		if !now.Before(until) {
			delete(e.cooldown, ip)
		}
	}
	for _, result := range results {
		if result.ip == e.current.ip {
			e.rtt = result.rtt
			break
		}
	}
	best := e.bestLocked(now)
	changed := best.ip.IsValid() && (!e.current.ip.IsValid() || best.rtt <= e.rtt-edgeMinGain) && e.setLocked(best)
	e.mu.Unlock()
	if changed {
		e.onChange()
	}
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
	e.cooldown[selection.ip] = now.Add(edgeCooldown)
	e.setLocked(e.bestLocked(now))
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
	if *previous != e.activity {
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
	changed := e.setLocked(edgeResult{})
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
		selection := e.selection()
		candidates := e.candidates(ctx, ranges, selection.ip)
		results := e.probe(ctx, tlsConfig, candidates, selection.ip)
		if ctx.Err() != nil {
			return
		}
		e.update(results, time.Now())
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

func (e *edgePreference) candidates(ctx context.Context, ranges []netip.Prefix, current netip.Addr) []netip.Addr {
	candidates := slices.Clone(e.fixed)
	if len(candidates) == 0 {
		candidates = sampleEdgeIPs(ranges)
	}
	dnsCtx, cancel := context.WithTimeout(ctx, edgeProbeTimeout)
	defer cancel()
	ips, _ := net.DefaultResolver.LookupNetIP(dnsCtx, "ip4", e.host)
	candidates = append(candidates, ips...)
	if current.IsValid() {
		candidates = append(candidates, current)
	}
	seen := make(map[netip.Addr]bool, len(candidates))
	return slices.DeleteFunc(candidates, func(ip netip.Addr) bool {
		if !ip.Is4() || seen[ip] {
			return true
		}
		seen[ip] = true
		return false
	})
}
