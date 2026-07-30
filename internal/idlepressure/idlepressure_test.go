package idlepressure

import (
	"sync"
	"testing"
	"time"
)

type recordingDeadline struct {
	mu       sync.Mutex
	deadline time.Time
}

func (r *recordingDeadline) SetReadDeadline(deadline time.Time) error {
	r.mu.Lock()
	r.deadline = deadline
	r.mu.Unlock()
	return nil
}

func (r *recordingDeadline) remaining() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return time.Until(r.deadline)
}

func TestManagerSwitchesIdleTimeoutByPressure(t *testing.T) {
	manager := NewManager()
	manager.Configure(Policy{
		NormalTimeout:     10 * time.Minute,
		PressureTimeout:   2 * time.Minute,
		CriticalTimeout:   time.Minute,
		PressureThreshold: 2,
		CriticalThreshold: 3,
	})

	firstDeadline := &recordingDeadline{}
	first := manager.NewTracker(nil, firstDeadline)
	defer first.Close()
	assertRemainingNear(t, firstDeadline.remaining(), 10*time.Minute)

	secondDeadline := &recordingDeadline{}
	second := manager.NewTracker(nil, secondDeadline)
	defer second.Close()
	assertRemainingNear(t, firstDeadline.remaining(), 2*time.Minute)
	assertRemainingNear(t, secondDeadline.remaining(), 2*time.Minute)

	thirdDeadline := &recordingDeadline{}
	third := manager.NewTracker(nil, thirdDeadline)
	assertRemainingNear(t, firstDeadline.remaining(), time.Minute)
	assertRemainingNear(t, thirdDeadline.remaining(), time.Minute)

	third.Close()
	assertRemainingNear(t, firstDeadline.remaining(), 2*time.Minute)
}

func TestManagerTracksActiveConnections(t *testing.T) {
	manager := NewManager()
	manager.Configure(Policy{NormalTimeout: time.Minute})
	tracker := manager.NewTracker(nil, &recordingDeadline{})
	if got := manager.Active(); got != 1 {
		t.Fatalf("Active() = %d, want 1", got)
	}
	tracker.Close()
	if got := manager.Active(); got != 0 {
		t.Fatalf("Active() = %d, want 0", got)
	}
}

func TestManagerScopesPressureIndependently(t *testing.T) {
	manager := NewManager()
	manager.Configure(Policy{
		NormalTimeout:     10 * time.Minute,
		CriticalTimeout:   30 * time.Second,
		CriticalThreshold: 2,
	})

	peerAFirstDeadline := &recordingDeadline{}
	peerAFirst := manager.NewScopedTracker("peer-a", nil, peerAFirstDeadline)
	defer peerAFirst.Close()
	peerBDeadline := &recordingDeadline{}
	peerB := manager.NewScopedTracker("peer-b", nil, peerBDeadline)
	defer peerB.Close()
	peerASecond := manager.NewScopedTracker("peer-a", nil, &recordingDeadline{})
	defer peerASecond.Close()

	assertRemainingNear(t, peerAFirstDeadline.remaining(), 30*time.Second)
	assertRemainingNear(t, peerBDeadline.remaining(), 10*time.Minute)
}

func TestManagerReclaimsOnlyOldestEligibleConnectionInScope(t *testing.T) {
	manager := NewManager()
	var oldClosed, recentClosed, otherPeerClosed bool
	old := manager.NewScopedTracker("peer-a", func(error) { oldClosed = true })
	recent := manager.NewScopedTracker("peer-a", func(error) { recentClosed = true })
	otherPeer := manager.NewScopedTracker("peer-b", func(error) { otherPeerClosed = true })
	defer old.Close()
	defer recent.Close()
	defer otherPeer.Close()

	old.mu.Lock()
	old.last = time.Now().Add(-time.Minute)
	old.mu.Unlock()
	otherPeer.mu.Lock()
	otherPeer.last = time.Now().Add(-time.Minute)
	otherPeer.mu.Unlock()

	if !manager.ReclaimIdle("peer-a", 30*time.Second) {
		t.Fatal("ReclaimIdle() = false, want true")
	}
	if got := manager.Active(); got != 2 {
		t.Fatalf("Active() after reclaim = %d, want 2", got)
	}
	manager.mu.Lock()
	peerAActive := manager.byScope["peer-a"]
	manager.mu.Unlock()
	if peerAActive != 1 {
		t.Fatalf("peer-a active after reclaim = %d, want 1", peerAActive)
	}
	if !oldClosed {
		t.Fatal("old idle connection was not reclaimed")
	}
	if recentClosed {
		t.Fatal("recently active connection was reclaimed")
	}
	if otherPeerClosed {
		t.Fatal("connection from another peer was reclaimed")
	}
}

func TestManagerReclaimsOnlyAtCriticalPressure(t *testing.T) {
	manager := NewManager()
	manager.Configure(Policy{CriticalThreshold: 2})
	closed := 0
	first := manager.NewScopedTracker("peer-a", func(error) { closed++ })
	defer first.Close()
	first.mu.Lock()
	first.last = time.Now().Add(-time.Minute)
	first.mu.Unlock()

	if manager.ReclaimIdleIfCritical("peer-a", 30*time.Second) {
		t.Fatal("ReclaimIdleIfCritical() below threshold = true, want false")
	}
	second := manager.NewScopedTracker("peer-a", nil)
	defer second.Close()
	if !manager.ReclaimIdleIfCritical("peer-a", 30*time.Second) {
		t.Fatal("ReclaimIdleIfCritical() at threshold = false, want true")
	}
	if closed != 1 {
		t.Fatalf("closed = %d, want 1", closed)
	}
}

func assertRemainingNear(t *testing.T, got, want time.Duration) {
	t.Helper()
	const tolerance = 200 * time.Millisecond
	if got < want-tolerance || got > want+tolerance {
		t.Fatalf("remaining deadline = %s, want %s ± %s", got, want, tolerance)
	}
}
