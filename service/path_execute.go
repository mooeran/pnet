package service

import (
	"context"
	"errors"
	"slices"
	"time"

	"pnet/config"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/quic-go/quic-go"
)

func (m *pathManager) validateJobLocked(job *pathJob, current pathCandidates, candidate pathCandidate) error {
	p := job.peer
	if err := job.ctx.Err(); err != nil {
		return err
	}
	if job.policy != m.policy || p.version != job.version || p.job != job || current.key != job.key ||
		job.auth.advertisedCert != current.advertisedCert ||
		!slices.ContainsFunc(current.values, func(value pathCandidate) bool { return value.socket == candidate.socket }) {
		return pathFailure("stale")
	}
	if reason := m.settingsReasonLocked(); reason != "" {
		return pathFailure(reason)
	}
	if p.preferred != nil || p.draining != nil {
		return pathFailure("busy")
	}
	if !m.remoteSupports(p.id) {
		return pathFailure("unsupported")
	}
	if job.task.Source == "auto" && (p.paused || job.autoPolicy != m.autoPolicy ||
		m.settings.EffectiveMode() != config.PathAuto || p.baseline != job.baseline ||
		m.hasOrdinaryQUICLocked(p) ||
		(pathBaselineTransport(job.baseline) == "relay" && m.nativeQUICAfter(p, job.baseline.Stat().Opened))) {
		return pathFailure("stale")
	}
	if job.task.Action == "optimize" && !activeBusiness(p.ordinary[job.baseline], m.now()) {
		return pathFailure("no_baseline")
	}
	identity, err := m.verifyBaseline(job.baseline, p.id, p.name)
	if err != nil {
		return err
	}
	if identity.Serial != job.auth.remoteSerial || m.runtime.currentIdentity().Serial != job.auth.localSerial {
		return pathFailure("stale")
	}
	return m.checkPathRoute(candidate)
}

func (m *pathManager) approveDial(job *pathJob, candidate pathCandidate) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.withCandidates(job.peer.id, job.peer.name, m.now(), func(current pathCandidates) error {
		return m.validateJobLocked(job, current, candidate)
	})
}

func (m *pathManager) runPathJob(job *pathJob, candidates []pathCandidate) {
	status, reason := "failed", "no_candidate"
	defer func() {
		job.cancel()
		m.mu.Lock()
		if job.committed {
			m.active--
		} else {
			m.finishJobLocked(job, status, reason)
		}
		m.mu.Unlock()
		m.signal()
	}()
	attempts := 0
	for _, candidate := range candidates {
		if attempts == 2 {
			break
		}
		attempts++
		if err := job.ctx.Err(); err != nil {
			reason = pathReason(err, "cancelled")
			return
		}
		status, reason = m.tryPath(job, candidate)
		if status != "failed" {
			return
		}
		switch reason {
		case "unsafe_route", "filtered", "dial_failed", "timeout", "backoff", "black_hole":
			continue
		default:
			return
		}
	}
}

func (m *pathManager) tryPath(job *pathJob, candidate pathCandidate) (status, reason string) {
	p := job.peer
	started := time.Now()
	dialCtx, cancel := context.WithTimeout(job.ctx, pathDialTimeout)
	c, err := m.network.DialPathChecked(dialCtx, p.id, candidate.addr, func() error {
		return m.approveDial(job, candidate)
	})
	cancel()
	m.mu.Lock()
	job.task.CandidateSource = candidate.source
	job.task.HandshakeMS = float64(time.Since(started)) / float64(time.Millisecond)
	m.mu.Unlock()
	if err != nil {
		return "failed", pathReason(err, "dial_failed")
	}
	retained := false
	defer func() {
		if !retained {
			m.closePath(c)
		}
	}()
	if err := job.ctx.Err(); err != nil {
		return "failed", pathReason(err, "cancelled")
	}
	var socket *quic.Conn
	attempt, hasAttempt := c.(interface{ PathAttempt() uint64 })
	if !hasAttempt || attempt.PathAttempt() == 0 || c == job.baseline ||
		c.Stat().Direction != network.DirOutbound || !c.As(&socket) || socket == nil ||
		m.checkPathDestination(candidate, socket.RemoteAddr()) != nil {
		return "failed", "identity_failed"
	}
	verified, err := m.runtime.verifyPathIdentity(c, p.id)
	if err != nil || verified.Identity.PeerName != p.name {
		return "failed", pathReason(err, "identity_failed")
	}
	m.mu.Lock()
	job.task.CandidateRef = m.runtime.diagnostics.ref(c)
	m.mu.Unlock()
	check, nonce, err := m.newPathCheck(job.ctx, c)
	if err != nil {
		return "failed", pathHandshakeReason(err)
	}
	defer func() {
		if !retained {
			_ = check.Close()
		}
	}()
	var baseline network.Conn
	if job.task.Action == "optimize" {
		baseline = job.baseline
	}
	b, samples, err := m.comparePaths(job.ctx, baseline, c)
	m.mu.Lock()
	if baseline != nil {
		job.task.BaselineMS = b.milliseconds()
	}
	job.task.CandidateMS = samples.milliseconds()
	m.mu.Unlock()
	if err != nil {
		return "failed", pathReason(err, "sample_failed")
	}
	if err := m.approveDial(job, candidate); err != nil {
		return "failed", pathReason(err, "stale")
	}
	if job.task.Action == "probe" {
		return "verified", ""
	}
	if !qualifiesPath(b, samples) {
		return "kept", "quality"
	}
	if err := enablePath(job.ctx, check, nonce); err != nil {
		return "failed", pathHandshakeReason(err)
	}
	m.mu.Lock()
	err = m.withCandidates(p.id, p.name, m.now(), func(current pathCandidates) error {
		if err := m.validateJobLocked(job, current, candidate); err != nil {
			return err
		}
		if c.IsClosed() {
			return pathFailure("closed")
		}
		if _, err := m.runtime.verifyPathIdentity(c, p.id); err != nil {
			return err
		}
		now := m.now()
		p.version++
		p.preferred = &managedPath{conn: c, baseline: job.baseline, candidate: candidate,
			authorization: job.auth,
			taskID:        job.task.ID, auto: job.task.Source == "auto", since: now,
			lastUse: now, lastHealth: now, lastReview: now, control: check, enabled: true}
		// Record the commit before a new business stream can report a hit.
		job.committed = true
		job.task.Status, job.task.FinishedAt = "preferred", now
		p.job = nil
		p.lastReason = "preferred"
		p.cooling = false
		p.failures, p.next, p.blocked = 0, time.Time{}, ""
		m.recordLocked(job)
		retained = true
		return nil
	})
	preferred := p.preferred
	m.mu.Unlock()
	if err != nil {
		return "failed", pathReason(err, "stale")
	}
	go m.watchReceiver(p, preferred)
	return "preferred", ""
}

func pathHandshakeReason(err error) string {
	var stream *network.StreamError
	var conn *network.ConnError
	switch {
	case errors.As(err, &stream) && stream.ErrorCode == network.StreamGated,
		errors.As(err, &conn) && conn.ErrorCode == network.ConnGated:
		return "denied"
	case errors.As(err, &conn) && conn.ErrorCode == network.ConnRateLimited:
		return "busy"
	default:
		return pathReason(err, "path_error")
	}
}
