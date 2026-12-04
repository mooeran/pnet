package service

import (
	"testing"
	"time"

	"pnet/config"
)

func TestRegistryPresenceSinceUsesArrivalNotSignedTimestamp(t *testing.T) {
	gm, runtime, priv, certPEM, peerID, x25519Pub := setupSignedRegistryTestPeer(t, "slow-peer")
	runtime.cfg = &config.Config{}
	backend := &webuiBackend{runtime: runtime, startedAt: time.Now()}
	runtime.setRegistryPresenceHook(backend.noteRegistryPresenceHeartbeat)

	staleIngest := time.Now()
	staleTS := staleIngest.Add(-2 * time.Hour).Unix()
	staleRec := signedRegistryRecordForTest(t, priv, certPEM, "slow-peer", peerID, x25519Pub, staleTS)
	gm.processRegistryRecordAt(t.Context(), staleRec, staleIngest)

	newIngest := time.Now()
	signedAt := newIngest.Add(-30 * time.Second)
	newRec := signedRegistryRecordForTest(t, priv, certPEM, "slow-peer", peerID, x25519Pub, signedAt.Unix())
	gm.processRegistryRecordAt(t.Context(), newRec, newIngest)

	reg, ok := runtime.registry.get("slow-peer")
	if !ok || reg.SeenAt.IsZero() {
		t.Fatalf("registry SeenAt missing: %+v", reg)
	}
	if reg.SeenAt.Before(newIngest.Add(-500 * time.Millisecond)) || reg.SeenAt.After(newIngest.Add(500*time.Millisecond)) {
		t.Fatalf("expected arrival SeenAt near ingest, got %v ingest %v", reg.SeenAt, newIngest)
	}
	if !reg.SeenAt.After(signedAt) {
		t.Fatalf("registry SeenAt %v should be arrival after signed %v", reg.SeenAt, signedAt)
	}

	sampleAt := newIngest.Add(time.Second)
	backend.samplePresence(sampleAt)
	for _, n := range backend.nodesAt(sampleAt) {
		if n.PeerName != "slow-peer" {
			continue
		}
		if n.StatusSince == nil {
			t.Fatal("missing StatusSince")
		}
		if !n.StatusSince.Equal(reg.SeenAt) {
			t.Fatalf("StatusSince=%v want registry SeenAt %v (signed=%v)", *n.StatusSince, reg.SeenAt, signedAt)
		}
		return
	}
	t.Fatal("slow-peer not found")
}

func TestCompensatedPresenceSpanSurvivesFollowupHeartbeatAndSample(t *testing.T) {
	gm, runtime, priv, certPEM, peerID, x25519Pub := setupSignedRegistryTestPeer(t, "comp-peer")
	runtime.cfg = &config.Config{}
	backend := &webuiBackend{runtime: runtime, startedAt: time.Now()}
	runtime.setRegistryPresenceHook(backend.noteRegistryPresenceHeartbeat)

	// Stale cache ingest (no online span).
	staleIngest := time.Now()
	staleTS := staleIngest.Add(-2 * time.Hour).Unix()
	staleRec := signedRegistryRecordForTest(t, priv, certPEM, "comp-peer", peerID, x25519Pub, staleTS)
	gm.processRegistryRecordAt(t.Context(), staleRec, staleIngest)
	backend.presenceMu.Lock()
	_, hasSpan := backend.presence["comp-peer"]
	backend.presenceMu.Unlock()
	if hasSpan {
		t.Fatal("stale first record must not open a presence span")
	}

	// Signed 12:00:00 at 12:01:20 (80s slow clock).
	ingest1 := time.Now()
	signed1 := ingest1.Add(-80 * time.Second)
	rec1 := signedRegistryRecordForTest(t, priv, certPEM, "comp-peer", peerID, x25519Pub, signed1.Unix())
	gm.processRegistryRecordAt(t.Context(), rec1, ingest1)
	reg, ok := runtime.registry.get("comp-peer")
	if !ok || reg.SeenAt.IsZero() {
		t.Fatalf("missing registry SeenAt: %+v", reg)
	}
	wantSince := reg.SeenAt

	// Follow-up heartbeat at 12:01:31 before the first UI sample.
	signed2 := signed1.Add(91 * time.Second)
	ingest2 := signed2.Add(50 * time.Millisecond)
	rec2 := signedRegistryRecordForTest(t, priv, certPEM, "comp-peer", peerID, x25519Pub, signed2.Unix())
	gm.processRegistryRecordAt(t.Context(), rec2, ingest2)

	sampleAt := ingest1.Add(12 * time.Second) // 12:01:32
	backend.samplePresence(sampleAt)
	for _, n := range backend.nodesAt(sampleAt) {
		if n.PeerName != "comp-peer" {
			continue
		}
		if n.StatusSince == nil {
			t.Fatal("missing StatusSince")
		}
		if !n.StatusSince.Equal(wantSince) {
			t.Fatalf("sample after follow-up heartbeat: StatusSince=%v want %v (sample=%v signed1=%v signed2=%v)",
				*n.StatusSince, wantSince, sampleAt, signed1, signed2)
		}
		return
	}
	t.Fatal("comp-peer not found")
}