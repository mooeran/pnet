package service

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"testing"
	"time"

	"pnet/enroll"
)

// fakeRenewClock is a deterministic clock: sleeping advances time instantly.
type fakeRenewClock struct {
	t      *testing.T
	now    time.Time
	sleeps []time.Duration
}

func (c *fakeRenewClock) Now() time.Time { return c.now }

func (c *fakeRenewClock) Sleep(ctx context.Context, d time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	if d <= 0 {
		c.t.Fatalf("scheduler slept for non-positive duration %v", d)
	}
	if len(c.sleeps) > 100000 {
		c.t.Fatal("scheduler did not converge")
	}
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	return true
}

// fakeLeaf mirrors pki.IssueLeafFromCSR: NotBefore is backdated by 5 minutes.
func fakeLeaf(issuedAt time.Time, validity time.Duration) *x509.Certificate {
	return &x509.Certificate{NotBefore: issuedAt.Add(-5 * time.Minute), NotAfter: issuedAt.Add(validity)}
}

const thirtyDays = 30 * 24 * time.Hour

func TestRenewSchedulerRenewsAtTwoThirdsOfLifetime(t *testing.T) {
	clock := &fakeRenewClock{t: t, now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	leaf := fakeLeaf(clock.now, thirtyDays)
	var renewals []time.Time
	var expected []time.Time
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	renewScheduler{
		now:   clock.Now,
		sleep: clock.Sleep,
		leaf:  func() *x509.Certificate { return leaf },
		renew: func(context.Context) error {
			expected = append(expected, renewAt(leaf))
			renewals = append(renewals, clock.now)
			leaf = fakeLeaf(clock.now, thirtyDays)
			if len(renewals) == 3 {
				cancel()
			}
			return nil
		},
	}.run(ctx)

	if len(renewals) != 3 {
		t.Fatalf("renewals = %v", renewals)
	}
	for i := range renewals {
		// Sleeps are capped at renewCheckMax, so renewal fires exactly at the
		// 2/3 point rather than up to an hour late.
		if !renewals[i].Equal(expected[i]) {
			t.Fatalf("renewal %d at %v, want %v", i, renewals[i], expected[i])
		}
	}
	// 2/3 of (30 days + 5 minute backdate) after issuance, minus the backdate.
	wantGap := (thirtyDays+5*time.Minute)*2/3 - 5*time.Minute
	for i := 1; i < len(renewals); i++ {
		if gap := renewals[i].Sub(renewals[i-1]); gap != wantGap {
			t.Fatalf("gap %d = %v, want %v", i, gap, wantGap)
		}
	}
	if first := renewals[0].Sub(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)); first < 19*24*time.Hour || first > 21*24*time.Hour {
		t.Fatalf("first renewal after %v, want about 20 days", first)
	}
	for _, d := range clock.sleeps {
		if d > renewCheckMax {
			t.Fatalf("sleep %v exceeds renewCheckMax", d)
		}
	}
}

func TestRenewSchedulerBacksOffAndResets(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := &fakeRenewClock{t: t, now: start}
	leaf := fakeLeaf(start, thirtyDays)
	// Calls 1-7 fail, 8 succeeds, 9 fails, 10 succeeds.
	results := []bool{false, false, false, false, false, false, false, true, false, true}
	var calls []time.Time
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	renewScheduler{
		now:   clock.Now,
		sleep: clock.Sleep,
		leaf:  func() *x509.Certificate { return leaf },
		renew: func(context.Context) error {
			calls = append(calls, clock.now)
			ok := results[len(calls)-1]
			if len(calls) == len(results) {
				cancel()
			}
			if !ok {
				return errors.New("server unavailable")
			}
			leaf = fakeLeaf(clock.now, thirtyDays)
			return nil
		},
	}.run(ctx)

	if len(calls) != len(results) {
		t.Fatalf("calls = %d", len(calls))
	}
	wantBackoff := []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour, time.Hour}
	for i, want := range wantBackoff {
		if got := calls[i+1].Sub(calls[i]); got != want {
			t.Fatalf("retry %d after %v, want %v", i+1, got, want)
		}
	}
	// After the success the next cycle waits for the new certificate, and its
	// first failure retries after the reset minimum backoff.
	if gap := calls[8].Sub(calls[7]); gap < 19*24*time.Hour {
		t.Fatalf("next cycle started after %v, want about 20 days", gap)
	}
	if got := calls[9].Sub(calls[8]); got != renewRetryMin {
		t.Fatalf("backoff after success not reset: %v", got)
	}
}

func TestRenewSchedulerDoesNotSpinOnAlreadyDueCertificate(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := &fakeRenewClock{t: t, now: start}
	leaf := fakeLeaf(start.Add(-thirtyDays), thirtyDays) // already expired: due now
	var calls []time.Time
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	renewScheduler{
		now:   clock.Now,
		sleep: clock.Sleep,
		leaf:  func() *x509.Certificate { return leaf },
		renew: func(context.Context) error {
			calls = append(calls, clock.now)
			if len(calls) > 50 {
				t.Fatalf("renewed %d times without sleeping: busy loop", len(calls))
			}
			// A 1-minute certificate is due immediately because of the
			// 5-minute NotBefore backdate.
			leaf = fakeLeaf(clock.now, time.Minute)
			if len(calls) == 5 {
				cancel()
			}
			return nil
		},
	}.run(ctx)

	if len(calls) != 5 {
		t.Fatalf("calls = %d", len(calls))
	}
	if !calls[0].Equal(start) {
		t.Fatalf("overdue certificate must renew immediately, got %v", calls[0].Sub(start))
	}
	for i := 1; i < len(calls); i++ {
		if gap := calls[i].Sub(calls[i-1]); gap < renewRetryMin {
			t.Fatalf("renewal %d only %v after previous: busy loop", i, gap)
		}
	}
}

func TestRenewSchedulerStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		renewScheduler{
			now:   time.Now,
			sleep: sleepCtx,
			leaf:  func() *x509.Certificate { return fakeLeaf(time.Now(), thirtyDays) },
			renew: func(context.Context) error { t.Error("renew must not run"); return nil },
		}.run(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("scheduler did not stop after cancel")
	}
}

// TestRenewSchedulerFiresRealRenewal fast-forwards a fake clock to the 2/3
// point and lets the scheduler call the real renewCertificate against a real
// enroll server, as certRenewLoop does in the daemon.
func TestRenewSchedulerFiresRealRenewal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime, sec, _ := newEnrolledRuntime(t, ctx)
	original := sec.certs.Leaf()
	clock := &fakeRenewClock{t: t, now: time.Now()}
	var firedAt time.Time

	renewScheduler{
		now:   clock.Now,
		sleep: clock.Sleep,
		leaf:  sec.certs.Leaf,
		renew: func(ctx context.Context) error {
			firedAt = clock.now
			err := runtime.renewCertificate(ctx)
			cancel()
			return err
		},
	}.run(ctx)

	if !firedAt.Equal(renewAt(original)) {
		t.Fatalf("renewal fired at %v, want %v", firedAt, renewAt(original))
	}
	if len(clock.sleeps) == 0 {
		t.Fatal("scheduler should have waited before renewing a fresh certificate")
	}
	if sec.certs.Leaf().SerialNumber.Cmp(original.SerialNumber) == 0 {
		t.Fatal("certificate was not renewed and hot-swapped")
	}
}

func TestRenewSchedulerWakeAndMinGapCoalescing(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := &fakeRenewClock{t: t, now: start}
	leaf := fakeLeaf(start, thirtyDays)
	wakeCh := make(chan struct{}, 1)
	var checkTimes []time.Time
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Pre-program one sleep step to be woken 2s into the 5m wait, then trigger an immediate wake later.
	step := 0
	renewScheduler{
		now:           clock.Now,
		wake:          wakeCh,
		leaf:          func() *x509.Certificate { return leaf },
		checkInterval: 5 * time.Minute,
		minCheckGap:   10 * time.Second,
		renew:         func(context.Context) error { t.Fatal("renew must not fire early"); return nil },
		sleepWake: func(ctx context.Context, d time.Duration, w <-chan struct{}) (bool, bool) {
			if ctx.Err() != nil {
				return false, false
			}
			step++
			switch step {
			case 1:
				// Interrupted by wake only 2s after startup check (< minCheckGap 10s).
				clock.now = clock.now.Add(2 * time.Second)
				return true, true
			case 2:
				// Must wait only the remaining 8s (until +10s), NOT full 5m and NOT 0s busy loop.
				if d != 8*time.Second {
					t.Fatalf("coalesced sleep = %v, want 8s", d)
				}
				clock.now = clock.now.Add(d)
				return false, true
			case 3:
				// Now outside minGap: wake 15s later should check immediately.
				if d != 5*time.Minute {
					t.Fatalf("normal wait = %v, want 5m", d)
				}
				clock.now = clock.now.Add(15 * time.Second)
				return true, true
			default:
				cancel()
				return false, false
			}
		},
		check: func(context.Context) error {
			checkTimes = append(checkTimes, clock.now)
			if len(checkTimes) == 3 {
				cancel()
			}
			return nil
		},
	}.run(ctx)

	if len(checkTimes) != 3 {
		t.Fatalf("checks = %v, want 3 calls", checkTimes)
	}
	if !checkTimes[0].Equal(start) || !checkTimes[1].Equal(start.Add(10*time.Second)) || !checkTimes[2].Equal(start.Add(25*time.Second)) {
		t.Fatalf("check timestamps = %v", checkTimes)
	}
}

func TestRenewScheduler404DisablesProactiveCheck(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := &fakeRenewClock{t: t, now: start}
	leaf := fakeLeaf(start, thirtyDays)
	checkCalls := 0
	renewCalls := 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	renewScheduler{
		now:           clock.Now,
		sleep:         clock.Sleep,
		leaf:          func() *x509.Certificate { return leaf },
		checkInterval: 5 * time.Minute,
		minCheckGap:   10 * time.Second,
		check: func(context.Context) error {
			checkCalls++
			return &enroll.HTTPError{Status: http.StatusNotFound, Message: "404 page not found"}
		},
		renew: func(context.Context) error {
			renewCalls++
			cancel()
			return nil
		},
	}.run(ctx)

	if checkCalls != 1 {
		t.Fatalf("expected 404 to disable future proactive checks after 1 attempt, got %d", checkCalls)
	}
	if renewCalls != 1 {
		t.Fatalf("expected scheduled 2/3 renew to still run, got %d", renewCalls)
	}
}

func TestRenewSchedulerCheckFailureBacksOffAcrossWakes(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := &fakeRenewClock{t: t, now: start}
	leaf := fakeLeaf(start, thirtyDays)
	wakeCh := make(chan struct{}, 1)
	var checkTimes []time.Time
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sleepCount := 0
	renewScheduler{
		now:           clock.Now,
		wake:          wakeCh,
		leaf:          func() *x509.Certificate { return leaf },
		checkInterval: 5 * time.Minute,
		minCheckGap:   10 * time.Second,
		renew:         func(context.Context) error { t.Fatal("unexpected renew"); return nil },
		sleepWake: func(ctx context.Context, d time.Duration, _ <-chan struct{}) (bool, bool) {
			if ctx.Err() != nil {
				return false, false
			}
			sleepCount++
			if sleepCount == 1 {
				// Simulate a wake arriving 30s into the 5m backoff; scheduler must finish remaining 4m30s before retrying.
				clock.now = clock.now.Add(30 * time.Second)
				return true, true
			}
			clock.now = clock.now.Add(d)
			return false, true
		},
		check: func(context.Context) error {
			checkTimes = append(checkTimes, clock.now)
			if len(checkTimes) == 3 {
				cancel()
			}
			return &enroll.HTTPError{Status: http.StatusForbidden, Message: "revoked"}
		},
	}.run(ctx)

	if len(checkTimes) != 3 {
		t.Fatalf("checkTimes = %v", checkTimes)
	}
	if gap1 := checkTimes[1].Sub(checkTimes[0]); gap1 != 5*time.Minute {
		t.Fatalf("first backoff gap = %v, want 5m", gap1)
	}
	if gap2 := checkTimes[2].Sub(checkTimes[1]); gap2 != 10*time.Minute {
		t.Fatalf("second backoff gap = %v, want 10m", gap2)
	}
}
