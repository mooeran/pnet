package httptun

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"testing"
	"time"
)

type partialErrorConn struct {
	net.Conn
	failed bool
}

func (c *partialErrorConn) Write(p []byte) (int, error) {
	if !c.failed {
		c.failed = true
		n, _ := c.Conn.Write(p[:min(2, len(p))])
		return n, errors.New("injected partial write")
	}
	return c.Conn.Write(p)
}

func TestSessionV2UploadOffsetDeduplicatesAndRejectsGap(t *testing.T) {
	s := NewSession("sid", "target", time.Now())
	s.ConfigureV2(1024)
	server, target := net.Pipe()
	defer server.Close()
	defer target.Close()
	s.BindConn(server)
	got := make(chan []byte, 1)
	go func() { b := make([]byte, 3); _, _ = io.ReadFull(target, b); got <- b }()
	ack, exact, err := s.WriteUpload(0, []byte("abc"))
	if err != nil || !exact || ack != 3 {
		t.Fatalf("first upload ack=%d exact=%v err=%v", ack, exact, err)
	}
	ack, exact, err = s.WriteUpload(0, []byte("abc"))
	if err != nil || exact || ack != 3 {
		t.Fatalf("duplicate upload ack=%d exact=%v err=%v", ack, exact, err)
	}
	ack, exact, err = s.WriteUpload(5, []byte("x"))
	if err != nil || exact || ack != 3 {
		t.Fatalf("gap upload ack=%d exact=%v err=%v", ack, exact, err)
	}
	if data := <-got; !bytes.Equal(data, []byte("abc")) {
		t.Fatalf("target data=%q", data)
	}
}

func TestSessionV2UploadPartialWriteAdvancesAck(t *testing.T) {
	s := NewSession("sid", "target", time.Now())
	s.ConfigureV2(1024)
	server, target := net.Pipe()
	defer server.Close()
	defer target.Close()
	s.BindConn(&partialErrorConn{Conn: server})
	got := make(chan []byte, 1)
	go func() { b := make([]byte, 5); _, _ = io.ReadFull(target, b); got <- b }()
	ack, exact, err := s.WriteUpload(0, []byte("abcde"))
	if err == nil || !exact || ack != 2 {
		t.Fatalf("partial ack=%d exact=%v err=%v", ack, exact, err)
	}
	ack, exact, err = s.WriteUpload(ack, []byte("cde"))
	if err != nil || !exact || ack != 5 {
		t.Fatalf("retry ack=%d exact=%v err=%v", ack, exact, err)
	}
	if data := <-got; string(data) != "abcde" {
		t.Fatalf("target received %q", data)
	}
}

func TestSessionV2DownloadAckIsIdempotent(t *testing.T) {
	s := NewSession("sid", "target", time.Now())
	s.ConfigureV2(16)
	_ = s.AppendDownload([]byte("abcdef"))
	if err := s.AckDownload(4); err != nil {
		t.Fatal(err)
	}
	if err := s.AckDownload(4); err != nil {
		t.Fatalf("duplicate ack: %v", err)
	}
	if err := s.AckDownload(2); err != nil {
		t.Fatalf("older ack: %v", err)
	}
}

func TestSessionV2DataOperationsRefreshActivity(t *testing.T) {
	old := time.Now().Add(-time.Hour)
	s := NewSession("sid", "target", old)
	s.ConfigureV2(16)
	server, target := net.Pipe()
	defer server.Close()
	defer target.Close()
	s.BindConn(server)
	go func() { _, _ = io.Copy(io.Discard, target) }()
	if _, _, err := s.WriteUpload(0, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if !s.LastActive().After(old) {
		t.Fatal("upload did not refresh activity")
	}
	s.mu.Lock()
	s.lastActive = old
	s.mu.Unlock()
	if !s.AppendDownload([]byte("y")) || !s.LastActive().After(old) {
		t.Fatal("download append did not refresh activity")
	}
	s.mu.Lock()
	s.lastActive = old
	s.mu.Unlock()
	if err := s.AckDownload(1); err != nil || !s.LastActive().After(old) {
		t.Fatal("download ack did not refresh activity")
	}
}

func TestSessionV2DownloadOffsetsProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	for size := 1; size <= 4096; size *= 2 {
		payload := make([]byte, size)
		_, _ = rng.Read(payload)
		s := NewSession("sid", "target", time.Now())
		s.ConfigureV2(size + 1)
		if !s.AppendDownload(payload) {
			t.Fatal("append unexpectedly rejected")
		}
		cut := rng.Intn(size + 1)
		first, end, _, err := s.DownloadSnapshot(0)
		if err != nil || end != int64(size) || !bytes.Equal(first, payload) {
			t.Fatalf("initial snapshot size=%d end=%d err=%v", size, end, err)
		}
		if err := s.AckDownload(int64(cut)); err != nil {
			t.Fatalf("ack cut=%d: %v", cut, err)
		}
		rest, end, _, err := s.DownloadSnapshot(int64(cut))
		if err != nil || end != int64(size) || !bytes.Equal(rest, payload[cut:]) {
			t.Fatalf("resume mismatch size=%d cut=%d", size, cut)
		}
		if err := s.AckDownload(int64(cut - 1)); cut > 0 && err != nil {
			t.Fatalf("idempotent older ack rejected: %v", err)
		}
		if err := s.AckDownload(int64(size + 1)); err == nil {
			t.Fatal("out-of-range ack accepted")
		}
	}
}

func TestSessionResumeTokenRotationAndBinding(t *testing.T) {
	now := time.Now()
	s := NewSession("sid", "target", now)
	s.ConfigureV2(8)
	token, err := s.InitializeResume("Bearer subject", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Resume("wrong", "req-wrong", "Bearer subject", 0, 0, now); err == nil {
		t.Fatal("wrong token accepted")
	}
	if _, err := s.Resume(token, "req-other", "Bearer other", 0, 0, now); err == nil {
		t.Fatal("wrong subject accepted")
	}
	rotated, err := s.Resume(token, "req-1", "Bearer subject", 0, 0, now)
	if err != nil || rotated == "" || rotated == token {
		t.Fatalf("resume rotation token=%q err=%v", rotated, err)
	}
	if _, err := s.Resume(token, "req-2", "Bearer subject", 0, 0, now); err == nil {
		t.Fatal("old token accepted after rotation")
	}
	if _, err := s.Resume(rotated, "req-3", "Bearer subject", 0, 0, now); err != nil {
		t.Fatalf("rotated token rejected: %v", err)
	}
}

func TestSessionResumeRequestReplayRotatesFromOldToken(t *testing.T) {
	now := time.Now()
	s := NewSession("sid", "target", now)
	s.ConfigureV2(8)
	token, _ := s.InitializeResume("subject", time.Minute)
	first, err := s.Resume(token, "stable-req", "subject", 0, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Resume(token, "stable-req", "subject", 0, 0, now.Add(time.Millisecond))
	if err != nil {
		t.Fatalf("replay rejected: %v", err)
	}
	if first != second || second == token {
		t.Fatal("resume replay did not return the original rotated token")
	}
	if _, err := s.Resume(second, "next-req", "subject", 0, 0, now.Add(2*time.Millisecond)); err != nil {
		t.Fatalf("latest token rejected: %v", err)
	}
}

func TestSessionSuccessfulRequestClearsDetachedTime(t *testing.T) {
	now := time.Now()
	s := NewSession("sid", "target", now)
	s.Detach(now)
	s.ConfirmAttached(now.Add(time.Second))
	s.mu.RLock()
	detachedAt := s.detachedAt
	state := s.state
	s.mu.RUnlock()
	if !detachedAt.IsZero() || state != SessionActive {
		t.Fatalf("detachedAt=%v state=%s", detachedAt, state)
	}
}

func TestSessionResumePreservesUploadHalfClose(t *testing.T) {
	now := time.Now()
	s := NewSession("sid", "target", now)
	s.Activate(now)
	s.ConfigureV2(8)
	token, _ := s.InitializeResume("subject", time.Minute)
	s.Detach(now)
	s.CloseUpload(now)
	rotated, err := s.Resume(token, "req", "subject", 0, 0, now.Add(time.Second))
	if err != nil || rotated == "" || s.State() != SessionHalfClosedUpload {
		t.Fatalf("token=%q state=%s err=%v", rotated, s.State(), err)
	}
	if _, _, err := s.WriteUpload(0, []byte("x")); !errors.Is(err, ErrUploadClosed) {
		t.Fatalf("post-FIN upload err=%v", err)
	}
}

func TestSessionResumeAfterQuietPeriodStartsGraceAtDetach(t *testing.T) {
	now := time.Now()
	s := NewSession("sid", "target", now)
	s.ConfigureV2(8)
	token, _ := s.InitializeResume("subject", time.Minute)
	if _, err := s.Resume(token, "req", "subject", 0, 0, now.Add(time.Hour)); err != nil {
		t.Fatalf("immediate resume after quiet period rejected: %v", err)
	}
}

func TestSessionResumeValidationFailureRestoresPriorState(t *testing.T) {
	now := time.Now()
	s := NewSession("sid", "target", now)
	s.ConfigureV2(8)
	token, _ := s.InitializeResume("subject", time.Minute)
	if _, err := s.Resume("wrong", "req", "subject", 0, 0, now); err == nil {
		t.Fatal("wrong token accepted")
	}
	s.mu.RLock()
	state, detached := s.state, s.detachedAt
	s.mu.RUnlock()
	if state != SessionOpening && state != SessionActive || !detached.IsZero() {
		t.Fatalf("active failure state=%s detached=%v", state, detached)
	}
	s.Activate(now)
	s.Detach(now.Add(time.Second))
	if _, err := s.Resume(token, "req2", "subject", 1, 0, now.Add(2*time.Second)); err == nil {
		t.Fatal("invalid offset accepted")
	}
	s.mu.RLock()
	state, detached = s.state, s.detachedAt
	s.mu.RUnlock()
	if state != SessionDetached || !detached.Equal(now.Add(time.Second)) {
		t.Fatalf("detached failure state=%s detached=%v", state, detached)
	}
}

func TestSessionResumeExpiryAndBufferBound(t *testing.T) {
	now := time.Now()
	s := NewSession("sid", "target", now)
	s.ConfigureV2(4)
	if !s.AppendDownload([]byte("1234")) || s.AppendDownload([]byte("5")) {
		t.Fatal("resume buffer bound not enforced")
	}
	token, err := s.InitializeResume("subject", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s.Detach(now)
	if _, err := s.Resume(token, "req", "subject", 0, 0, now.Add(2*time.Second)); err == nil {
		t.Fatal("expired resume accepted")
	}
	if s.State() != SessionExpired {
		t.Fatalf("state=%s want expired", s.State())
	}
	if s.ClosedReason() != "resume_grace_timeout" {
		t.Fatalf("reason=%q", s.ClosedReason())
	}
}

func TestSessionHalfCloseState(t *testing.T) {
	now := time.Now()
	s := NewSession("sid", "127.0.0.1:5432", now)
	s.Activate(now)

	s.CloseUpload(now.Add(1 * time.Second))
	if got := s.State(); got != SessionHalfClosedUpload {
		t.Fatalf("unexpected state after upload close: %s", got)
	}

	s.CloseDownload(now.Add(2 * time.Second))
	if got := s.State(); got != SessionClosed {
		t.Fatalf("unexpected state after both closed: %s", got)
	}
}

func TestSessionManagerLimit(t *testing.T) {
	mgr := NewSessionManager(1, time.Minute)
	defer mgr.Close()

	if _, err := mgr.Create("127.0.0.1:5432"); err != nil {
		t.Fatalf("create first session: %v", err)
	}
	if _, err := mgr.Create("127.0.0.1:3306"); err == nil {
		t.Fatal("expected limit error")
	}
}

func TestSessionManagerReclaimsOldIdleConnectionAtLimit(t *testing.T) {
	now := time.Now()
	mgr := NewSessionManagerWithClock(1, time.Minute, func() time.Time { return now })
	defer mgr.Close()
	old, err := mgr.Create("old")
	if err != nil {
		t.Fatalf("create old session: %v", err)
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	old.BindConn(serverConn)

	now = now.Add(sessionPressureIdle + time.Millisecond)
	fresh, err := mgr.Create("fresh")
	if err != nil {
		t.Fatalf("create fresh session: %v", err)
	}
	if fresh == nil || mgr.Count() != 1 {
		t.Fatalf("fresh=%v count=%d, want a single fresh session", fresh, mgr.Count())
	}
	if got := old.ClosedReason(); got != "pressure_reclaimed" {
		t.Fatalf("old close reason = %q, want pressure_reclaimed", got)
	}
	if _, ok := mgr.Get(old.ID); ok {
		t.Fatal("old idle session remains registered")
	}
}

func TestSessionManagerPreservesValidTombstoneUnderPressure(t *testing.T) {
	now := time.Now()
	mgr := NewSessionManagerWithClock(1, time.Minute, func() time.Time { return now })
	defer mgr.Close()
	old, _ := mgr.Create("old")
	old.ConfigureV2(8)
	_, _ = old.InitializeResume("", time.Minute)
	old.MarkDownloadEOF(now)
	old.CloseUpload(now)
	old.CloseDownload(now)
	if _, err := mgr.Create("blocked"); err == nil {
		t.Fatal("valid tombstone was evicted under pressure")
	}
	if _, ok := mgr.Get(old.ID); !ok {
		t.Fatal("valid tombstone was removed")
	}
	now = now.Add(time.Minute + time.Millisecond)
	fresh, err := mgr.Create("fresh")
	if err != nil || fresh == nil || mgr.Count() != 1 {
		t.Fatalf("fresh=%v count=%d err=%v", fresh, mgr.Count(), err)
	}
	if _, ok := mgr.Get(old.ID); ok {
		t.Fatal("expired tombstone was not evicted")
	}
}

func TestSessionTimeoutCollection(t *testing.T) {
	base := time.Now()
	current := base
	mgr := NewSessionManagerWithClock(8, 20*time.Millisecond, func() time.Time { return current })
	defer mgr.Close()

	s, err := mgr.Create("127.0.0.1:5432")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	if mgr.Count() != 1 {
		t.Fatalf("expected 1 session, got %d", mgr.Count())
	}

	current = base.Add(30 * time.Millisecond)
	mgr.collectExpired()

	if mgr.Count() != 0 {
		t.Fatalf("expected expired session removed, got %d", mgr.Count())
	}
	if got := s.State(); got != SessionExpired {
		t.Fatalf("expected expired state, got %s", got)
	}
	if got := s.ClosedReason(); got != "idle_timeout" {
		t.Fatalf("reason=%q", got)
	}
}

func TestSessionManagerUsesResumeGraceForDetachedSession(t *testing.T) {
	base := time.Now()
	current := base
	mgr := NewSessionManagerWithClock(8, 20*time.Millisecond, func() time.Time { return current })
	defer mgr.Close()
	s, _ := mgr.Create("target")
	_, _ = s.InitializeResume("subject", 100*time.Millisecond)
	s.Detach(base)
	current = base.Add(30 * time.Millisecond)
	mgr.collectExpired()
	if mgr.Count() != 1 {
		t.Fatal("detached session expired at idle timeout before resume grace")
	}
	current = base.Add(101 * time.Millisecond)
	mgr.collectExpired()
	if mgr.Count() != 0 || s.State() != SessionExpired {
		t.Fatalf("count=%d state=%s", mgr.Count(), s.State())
	}
}

func TestSessionManagerExpiresDetachedBeforeLongIdleTimeout(t *testing.T) {
	base := time.Now()
	current := base
	mgr := NewSessionManagerWithClock(8, time.Minute, func() time.Time { return current })
	defer mgr.Close()
	s, _ := mgr.Create("target")
	_, _ = s.InitializeResume("subject", 10*time.Millisecond)
	s.Detach(base)
	current = base.Add(11 * time.Millisecond)
	mgr.collectExpired()
	if mgr.Count() != 0 {
		t.Fatal("detached session retained beyond resume grace")
	}
}

func TestSessionManagerUsesResumeGraceAfterDetachedUploadFIN(t *testing.T) {
	base := time.Now()
	current := base
	mgr := NewSessionManagerWithClock(8, time.Minute, func() time.Time { return current })
	defer mgr.Close()
	s, _ := mgr.Create("target")
	_, _ = s.InitializeResume("subject", 10*time.Millisecond)
	s.Detach(base)
	s.CloseUpload(base.Add(time.Millisecond))
	if s.State() != SessionHalfClosedUpload {
		t.Fatalf("state=%s", s.State())
	}
	current = base.Add(11 * time.Millisecond)
	mgr.collectExpired()
	if mgr.Count() != 0 {
		t.Fatal("half-closed detached session retained beyond resume grace")
	}
	if s.ClosedReason() != "resume_grace_timeout" {
		t.Fatalf("reason=%q", s.ClosedReason())
	}
}

func TestSessionManagerCollectsDetachedWhenIdleTimeoutDisabled(t *testing.T) {
	base := time.Now()
	current := base
	mgr := NewSessionManagerWithClock(8, 0, func() time.Time { return current })
	defer mgr.Close()
	s, _ := mgr.Create("target")
	_, _ = s.InitializeResume("subject", 10*time.Millisecond)
	s.Detach(base)
	current = base.Add(11 * time.Millisecond)
	mgr.collectExpired()
	if mgr.Count() != 0 || s.State() != SessionExpired {
		t.Fatalf("count=%d state=%s", mgr.Count(), s.State())
	}
}

func TestPacketRequestCacheTTLExpiry(t *testing.T) {
	origTTL := packetRequestCacheTTL
	packetRequestCacheTTL = 10 * time.Millisecond
	defer func() { packetRequestCacheTTL = origTTL }()

	s := NewSession("sid", "127.0.0.1:5432", time.Now())
	marker := "download:req-ttl"

	if cached, _, _, inFlight := s.StartPacketRequest(marker); cached || inFlight {
		t.Fatalf("expected first request to be new, got cached=%v inFlight=%v", cached, inFlight)
	}
	s.CompletePacketRequest(marker, 200, []byte("payload"))

	time.Sleep(20 * time.Millisecond)
	cached, _, _, inFlight := s.StartPacketRequest(marker)
	if cached || inFlight {
		t.Fatalf("expected expired cache to be treated as new, got cached=%v inFlight=%v", cached, inFlight)
	}
}

func TestPacketRequestCacheByteBudget(t *testing.T) {
	origBudget := maxTrackedPacketResponseBytes
	origTTL := packetRequestCacheTTL
	maxTrackedPacketResponseBytes = 64
	packetRequestCacheTTL = time.Minute
	defer func() {
		maxTrackedPacketResponseBytes = origBudget
		packetRequestCacheTTL = origTTL
	}()

	s := NewSession("sid", "127.0.0.1:5432", time.Now())
	for i := 0; i < 4; i++ {
		marker := fmt.Sprintf("download:req-%d", i)
		s.StartPacketRequest(marker)
		s.CompletePacketRequest(marker, 200, make([]byte, 24))
	}

	if s.packetRespSize > maxTrackedPacketResponseBytes {
		t.Fatalf("expected cache bytes <= budget (%d), got %d", maxTrackedPacketResponseBytes, s.packetRespSize)
	}
	if len(s.packetReqSeen) >= 4 {
		t.Fatalf("expected eviction under byte budget, got entries=%d", len(s.packetReqSeen))
	}
}

func TestTouchDoesNotShortenFutureActivityWindow(t *testing.T) {
	now := time.Now()
	s := NewSession("sid", "127.0.0.1:5432", now)
	future := now.Add(time.Second)
	s.TouchFuture(future)
	s.Touch(now.Add(100 * time.Millisecond))

	if got := s.LastActive(); !got.Equal(future) {
		t.Fatalf("touch shortened future activity window: got=%v want=%v", got, future)
	}
}
