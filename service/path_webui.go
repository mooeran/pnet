package service

import (
	"context"
	"fmt"
	"slices"
	"time"

	"pnet/config"
	"pnet/pki"
	"pnet/webui"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

func (b *webuiBackend) PathStatus(ctx context.Context, name string) (webui.PathStatusResponse, error) {
	if b.runtime.paths == nil {
		return webui.PathStatusResponse{Mode: config.PathOff, Reason: "unsupported"}, nil
	}
	return b.runtime.paths.status(ctx, name)
}

func (b *webuiBackend) PathAction(ctx context.Context, name string, req webui.PathActionRequest) (webui.PathTask, error) {
	if b.runtime.paths == nil {
		return webui.PathTask{}, webui.ErrDisabled
	}
	return b.runtime.paths.action(ctx, name, req)
}

func (b *webuiBackend) PathHistory(ctx context.Context, name, taskID string) ([]webui.PathTask, error) {
	m := b.runtime.paths
	if m == nil || !m.localAuthorized() {
		return nil, webui.ErrForbidden
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneHistoryLocked(m.now())
	out := []webui.PathTask{}
	current, hasCurrent := m.runtime.registry.get(name)
	for _, p := range m.peers {
		if p.name == name && p.job != nil && (!hasCurrent || p.id.String() == current.PeerID) &&
			(taskID == "" || p.job.task.ID == taskID) {
			out = append(out, p.job.task)
		}
	}
	for i := len(m.history) - 1; i >= 0 && len(out) < 20; i-- {
		entry := m.history[i]
		if entry.name == name && (!hasCurrent || entry.id.String() == current.PeerID) &&
			(taskID == "" || entry.task.ID == taskID) {
			out = append(out, entry.task)
		}
	}
	if taskID != "" && len(out) == 0 {
		return nil, webui.ErrNotFound
	}
	return out, nil
}

func (m *pathManager) settingsSnapshot() *webui.PathOptimizationSettings {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return &webui.PathOptimizationSettings{Mode: m.settings.EffectiveMode(),
		Enabled: m.settings.Enabled, Accept: m.settings.Accept && m.listenerOptIn, Supported: m.network != nil}
}

type statusBaseline struct {
	network.Conn
	identity pki.Identity
}

func (m *pathManager) status(ctx context.Context, name string) (webui.PathStatusResponse, error) {
	m.mu.Lock()
	out := webui.PathStatusResponse{Mode: m.settings.EffectiveMode(), Enabled: m.settings.Enabled,
		Accept: m.settings.Accept && m.listenerOptIn, Supported: m.network != nil}
	out.Reason = m.settingsReasonLocked()
	if out.Reason == "disabled" && m.localAuthorized() {
		for _, p := range m.peers {
			if p.name == name && p.draining != nil {
				out.Draining++
				out.LastFallback = p.fallback
			}
		}
	}
	m.mu.Unlock()
	if out.Reason != "" {
		return out, nil
	}
	var baselines []statusBaseline
	var id peer.ID
	if rec, ok := m.runtime.registry.get(name); ok {
		id, _ = peer.Decode(rec.PeerID)
	}
	for _, c := range m.runtime.host.Network().Conns() {
		if err := ctx.Err(); err != nil {
			return webui.PathStatusResponse{}, err
		}
		if c.IsClosed() || (id != "" && c.RemotePeer() != id) {
			continue
		}
		verified, err := m.verifyBaseline(c, c.RemotePeer(), name)
		if err != nil {
			continue
		}
		if id == "" {
			id = c.RemotePeer()
		}
		if c.RemotePeer() == id && len(baselines) < 32 {
			baselines = append(baselines, statusBaseline{c, verified})
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(baselines) == 0 {
		for key, p := range m.peers {
			if p.name == name && (p.preferred != nil || p.draining != nil || p.paused) {
				if id != "" && id != key {
					out.Reason = "stale"
					return out, nil
				}
				id = key
			}
		}
	}
	out.Reason = m.settingsReasonLocked()
	if out.Reason != "" {
		return out, nil
	}
	if id == "" {
		out.Reason = "no_baseline"
		return out, nil
	}
	p := m.ensurePeerLocked(id, name)
	if p == nil {
		out.Reason = "busy"
		return out, nil
	}
	now := m.now()
	err := m.refreshCandidatesLocked(p, now)
	out.Paused, out.LastReason, out.LastFallback = p.paused, p.lastReason, p.fallback
	out.NextAllowed = m.peerNextLocked(p)
	if p.recheckAt.After(out.NextAllowed) {
		out.NextAllowed = p.recheckAt
	}
	if !out.NextAllowed.After(now) {
		out.NextAllowed = time.Time{}
	}
	if p.preferred != nil {
		out.PreferredRef = m.runtime.diagnostics.ref(p.preferred.conn)
		out.Used = p.preferred.used
	}
	if p.draining != nil {
		out.Draining = 1
	}
	if in := m.inbound[id]; in != nil && in.draining {
		out.Draining++
	}
	if p.preferred != nil || p.job != nil || p.paused || len(baselines) > 0 {
		out.RestoreRef = m.issueRefLocked(p, nil, now)
	}
	sources := []string{}
	candidateCount := 0
	if err == nil {
		for _, c := range p.candidates.values {
			candidateCount++
			if !slices.Contains(sources, c.source) {
				sources = append(sources, c.source)
			}
		}
	}
	for _, c := range baselines {
		stat := c.Stat()
		row := webui.PathBaseline{ConnRef: m.runtime.diagnostics.ref(c.Conn), Transport: pathBaselineTransport(c),
			Direction: stat.Direction.String(), Streams: stat.NumStreams, Candidates: candidateCount, Sources: sources}
		switch {
		case err != nil:
			row.Reason = pathReason(err, "stale")
		case !m.peerSupportsPathLocked(p):
			row.Reason = "unsupported"
		case p.preferred != nil || p.job != nil || p.draining != nil:
			row.Reason = "busy"
		case m.blockedForCurrentIdentityLocked(p, c.identity.Serial):
			row.Reason = p.blocked
		case now.Before(m.peerNextLocked(p)):
			row.Reason = "backoff"
			if p.cooling {
				row.Reason = "cooldown"
			}
		case candidateCount == 0:
			row.Reason = p.candidates.emptyReason()
		default:
			row.Ref = m.issueRefLocked(p, c.Conn, now)
			row.CanProbe = row.Ref != ""
			row.CanOptimize = row.CanProbe && activeBusiness(p.ordinary[c.Conn], now)
			if row.CanProbe && !row.CanOptimize {
				row.Reason = "no_recent_business"
			}
		}
		out.Baselines = append(out.Baselines, row)
	}
	if len(out.Baselines) == 0 && out.PreferredRef == "" {
		out.Reason = "no_baseline"
	}
	return out, nil
}

func (m *pathManager) issueRefLocked(p *pathPeer, c network.Conn, now time.Time) string {
	var current string
	for token, ref := range m.refs {
		if !now.Before(ref.expires) || (ref.conn != nil && ref.conn.IsClosed()) {
			delete(m.refs, token)
		} else if ref.id == p.id && ref.name == p.name && ref.conn == c && ref.version == p.version {
			current = token
		}
	}
	if current != "" {
		return current
	}
	if len(m.refs) >= pathMaxRefs {
		return ""
	}
	token := newPathToken()
	m.refs[token] = pathActionRef{id: p.id, name: p.name, conn: c, version: p.version, expires: now.Add(pathRefTTL)}
	return token
}

func (m *pathManager) action(ctx context.Context, name string, req webui.PathActionRequest) (webui.PathTask, error) {
	var empty webui.PathTask
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if req.RequestID == "" || len(req.RequestID) > 64 || req.Ref == "" || len(req.Ref) > 256 {
		return empty, webui.ErrInvalidName
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.settingsReasonLocked() {
	case "unsupported", "disabled":
		return empty, webui.ErrDisabled
	case "denied":
		return empty, webui.ErrForbidden
	}
	now := m.now()
	m.pruneHistoryLocked(now)
	// Retries accepted before a reference expired or changed return that task.
	current, hasCurrent := m.runtime.registry.get(name)
	matchesCurrent := func(id peer.ID) bool { return !hasCurrent || current.PeerID == id.String() }
	for _, entry := range m.history {
		if entry.name == name && entry.requestID == req.RequestID && (matchesCurrent(entry.id) || req.Action == "restore") {
			if entry.ref == req.Ref && entry.task.Action == req.Action {
				return entry.task, nil
			}
			return empty, webui.ErrConflict
		}
	}
	for _, p := range m.peers {
		if p.name == name && p.job != nil && p.job.requestID == req.RequestID && matchesCurrent(p.id) {
			if p.job.ref == req.Ref && p.job.task.Action == req.Action {
				return p.job.task, nil
			}
			return empty, webui.ErrConflict
		}
	}
	ref, ok := m.refs[req.Ref]
	if !ok || ref.name != name || !now.Before(ref.expires) || (!matchesCurrent(ref.id) && req.Action != "restore") {
		return empty, fmt.Errorf("%w: path reference expired or target changed", webui.ErrConflict)
	}
	p := m.peers[ref.id]
	if req.Action != "restore" {
		if current, exists := m.runtime.registry.get(name); exists && current.PeerID != ref.id.String() {
			return empty, fmt.Errorf("%w: target name changed", webui.ErrConflict)
		}
	}
	if p == nil || p.name != name || p.version != ref.version {
		return empty, fmt.Errorf("%w: path reference generation changed", webui.ErrConflict)
	}
	switch req.Action {
	case "restore", "resume_auto":
		if ref.conn != nil {
			return empty, webui.ErrConflict
		}
		p.paused = req.Action == "restore"
		p.version++
		p.eligibleAt = time.Time{}
		p.recheckAt = time.Time{}
		if p.paused {
			m.cancelJobLocked(p)
			if p.preferred != nil {
				m.drainLocked(p, p.preferred, "restored")
			}
		}
		status := "ready"
		draining := 0
		if p.paused {
			status = "reverted"
		}
		if p.draining != nil {
			draining = 1
		}
		job := &pathJob{peer: p, requestID: req.RequestID, ref: req.Ref,
			task: webui.PathTask{ID: newPathToken(), Action: req.Action, Source: "manual",
				Status: status, StartedAt: now, FinishedAt: now, Draining: draining}}
		m.recordLocked(job)
		m.signal()
		return job.task, nil
	case "probe", "optimize":
	default:
		return empty, webui.ErrInvalidName
	}
	id, err := m.verifyBaseline(ref.conn, ref.id, name)
	if err != nil {
		return empty, fmt.Errorf("%w: %s", webui.ErrConflict, pathReason(err, "identity_failed"))
	}
	if !m.peerSupportsPathLocked(p) {
		return empty, fmt.Errorf("%w: unsupported", webui.ErrDisabled)
	}
	if p.preferred != nil || p.draining != nil || p.job != nil {
		return empty, webui.ErrPathBusy
	}
	if len(m.queue) >= pathMaxQueue {
		m.metrics.queueFull.Inc()
		return empty, webui.ErrPathBusy
	}
	if m.blockedForCurrentIdentityLocked(p, id.Serial) {
		return empty, fmt.Errorf("%w: %s", webui.ErrForbidden, p.blocked)
	}
	m.trimStartsLocked(now)
	if now.Before(m.peerNextLocked(p)) || len(m.starts) >= pathMaxStarts {
		return empty, webui.ErrPathRateLimited
	}
	if req.Action == "optimize" && !activeBusiness(p.ordinary[ref.conn], now) {
		return empty, fmt.Errorf("%w: no recent outbound business on baseline", webui.ErrConflict)
	}
	if err := m.refreshCandidatesLocked(p, now); err != nil {
		return empty, fmt.Errorf("%w: %s", webui.ErrConflict, pathReason(err, "stale"))
	}
	if len(p.candidates.values) == 0 {
		return empty, fmt.Errorf("%w: %s", webui.ErrConflict, p.candidates.emptyReason())
	}
	job := m.enqueueLocked(p, ref.conn, req.Action, "manual", req.Ref, req.RequestID, id.Serial)
	m.signal()
	return job.task, nil
}
