package idlepressure

import (
	"errors"
	"net"
	"sync"
	"time"
)

type deadlineSetter interface {
	SetReadDeadline(time.Time) error
}

type Manager struct {
	mu       sync.Mutex
	trackers map[*Tracker]struct{}
	active   int
	byScope  map[string]int
	policy   Policy
}

type Tracker struct {
	timeout time.Duration
	mu      sync.Mutex
	peers   []deadlineSetter
	closed  bool
	last    time.Time
	close   func(error)
	manager *Manager
	scope   string
}

type Policy struct {
	NormalTimeout     time.Duration
	PressureTimeout   time.Duration
	CriticalTimeout   time.Duration
	PressureThreshold int
	CriticalThreshold int
}

func NewManager() *Manager {
	return &Manager{
		trackers: make(map[*Tracker]struct{}),
		byScope:  make(map[string]int),
	}
}

func (m *Manager) Configure(policy Policy) {
	m.mu.Lock()
	m.policy = policy
	trackers := m.snapshotTimeoutsLocked()
	m.mu.Unlock()
	m.applyTimeouts(trackers)
}

func (m *Manager) NewTracker(closeFn func(error), peers ...deadlineSetter) *Tracker {
	return m.NewScopedTracker("", closeFn, peers...)
}

func (m *Manager) NewScopedTracker(scope string, closeFn func(error), peers ...deadlineSetter) *Tracker {
	tracker := &Tracker{
		peers:   append([]deadlineSetter(nil), peers...),
		last:    time.Now(),
		close:   closeFn,
		manager: m,
		scope:   scope,
	}
	m.mu.Lock()
	m.trackers[tracker] = struct{}{}
	m.active++
	m.byScope[scope]++
	trackers := m.snapshotTimeoutsLocked()
	m.mu.Unlock()
	m.applyTimeouts(trackers)
	return tracker
}

func (m *Manager) Active() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

func (m *Manager) unregister(tracker *Tracker) {
	m.mu.Lock()
	if _, ok := m.trackers[tracker]; ok {
		delete(m.trackers, tracker)
		if m.active > 0 {
			m.active--
		}
		if m.byScope[tracker.scope] <= 1 {
			delete(m.byScope, tracker.scope)
		} else {
			m.byScope[tracker.scope]--
		}
	}
	trackers := m.snapshotTimeoutsLocked()
	m.mu.Unlock()
	m.applyTimeouts(trackers)
}

func (m *Manager) snapshotTimeoutsLocked() map[*Tracker]time.Duration {
	trackers := make(map[*Tracker]time.Duration, len(m.trackers))
	for tracker := range m.trackers {
		timeout := m.policy.NormalTimeout
		active := m.byScope[tracker.scope]
		if m.policy.CriticalThreshold > 0 && active >= m.policy.CriticalThreshold {
			timeout = m.policy.CriticalTimeout
		} else if m.policy.PressureThreshold > 0 && active >= m.policy.PressureThreshold {
			timeout = m.policy.PressureTimeout
		}
		trackers[tracker] = timeout
	}
	return trackers
}

// ReclaimIdle closes the oldest connection in scope that has not transferred
// data for at least minIdle. Callers should use this only while admission is
// under pressure or after a resource-limit error.
func (m *Manager) ReclaimIdle(scope string, minIdle time.Duration) bool {
	if minIdle <= 0 {
		return false
	}
	now := time.Now()
	var oldest *Tracker
	var oldestAt time.Time
	m.mu.Lock()
	for tracker := range m.trackers {
		if tracker.scope != scope || !tracker.idleForAtLeast(now, minIdle) {
			continue
		}
		last := tracker.lastActivity()
		if oldest == nil || last.Before(oldestAt) {
			oldest = tracker
			oldestAt = last
		}
	}
	m.mu.Unlock()
	return oldest != nil && oldest.closeIfIdle(time.Now(), minIdle, errIdleReclaimed)
}

func (m *Manager) ReclaimIdleIfCritical(scope string, minIdle time.Duration) bool {
	m.mu.Lock()
	critical := m.policy.CriticalThreshold > 0 && m.byScope[scope] >= m.policy.CriticalThreshold
	m.mu.Unlock()
	if !critical {
		return false
	}
	return m.ReclaimIdle(scope, minIdle)
}

func (m *Manager) applyTimeouts(trackers map[*Tracker]time.Duration) {
	for tracker, timeout := range trackers {
		tracker.setTimeout(timeout)
	}
}

func (t *Tracker) Touch() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.last = time.Now()
	t.applyDeadlineLocked()
}

func (t *Tracker) lastActivity() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.last
}

func (t *Tracker) idleForAtLeast(now time.Time, minIdle time.Duration) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.closed && now.Sub(t.last) >= minIdle
}

func (t *Tracker) setTimeout(timeout time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.timeout = timeout
	t.applyDeadlineLocked()
}

func (t *Tracker) applyDeadlineLocked() {
	deadline := time.Time{}
	if t.timeout > 0 {
		deadline = t.last.Add(t.timeout)
	}
	for _, peer := range t.peers {
		_ = peer.SetReadDeadline(deadline)
	}
}

func (t *Tracker) CloseOnTimeout(err error) {
	if err == nil {
		return
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		return
	}
	t.closeNow(err)
}

func (t *Tracker) closeNow(err error) bool {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return false
	}
	t.closed = true
	closeFn := t.close
	t.mu.Unlock()
	t.manager.unregister(t)
	if closeFn != nil {
		closeFn(err)
	}
	return true
}

func (t *Tracker) closeIfIdle(now time.Time, minIdle time.Duration, err error) bool {
	t.mu.Lock()
	if t.closed || now.Sub(t.last) < minIdle {
		t.mu.Unlock()
		return false
	}
	t.closed = true
	closeFn := t.close
	t.mu.Unlock()
	t.manager.unregister(t)
	if closeFn != nil {
		closeFn(err)
	}
	return true
}

func (t *Tracker) Close() {
	t.manager.unregister(t)
}

var errIdleReclaimed = errors.New("idle connection reclaimed under pressure")
