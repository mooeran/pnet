package service

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"pnet/internal/p2pstream"
	"pnet/pki"
	"pnet/tunnel"
	"pnet/vpn"
	"pnet/webui"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

type businessHost struct {
	host.Host
	paths *pathManager

	mu       sync.RWMutex
	handlers map[protocol.ID]network.StreamHandler
}

func newBusinessHost(r *nodeRuntime) *businessHost {
	return &businessHost{Host: r.host, paths: r.paths, handlers: make(map[protocol.ID]network.StreamHandler)}
}

func isBusinessProtocol(id protocol.ID) bool {
	return id == tunnel.ProtocolID || id == vpn.ProtocolID
}

func (h *businessHost) SetStreamHandler(id protocol.ID, handler network.StreamHandler) {
	if isBusinessProtocol(id) {
		h.mu.Lock()
		h.handlers[id] = handler
		h.mu.Unlock()
	}
	h.Host.SetStreamHandler(id, handler)
}

func (h *businessHost) RemoveStreamHandler(id protocol.ID) {
	h.mu.Lock()
	delete(h.handlers, id)
	h.mu.Unlock()
	h.Host.RemoveStreamHandler(id)
}

func (h *businessHost) handler(id protocol.ID) network.StreamHandler {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.handlers[id]
}

func (h *businessHost) StreamIdentity(s network.Stream) (pki.Identity, bool) {
	remote := s.Conn().RemotePeer()
	if !isManagedPath(s.Conn()) {
		if h.paths.runtime.verifiedPeers != nil {
			return h.paths.runtime.verifiedPeers.VerifiedIdentity(remote)
		}
		return pki.Identity{}, false
	}
	result, err := h.paths.runtime.verifyPathIdentity(s.Conn(), remote)
	if err != nil {
		return pki.Identity{}, false
	}
	return result.Identity, true
}

func (h *businessHost) Connect(ctx context.Context, info peer.AddrInfo) error {
	return h.paths.runtime.connectWithEvidence(ctx, info)
}

func (h *businessHost) OpenPreferred(ctx context.Context, id peer.ID, name string, proto protocol.ID) (network.Stream, error) {
	if !isBusinessProtocol(proto) || h.paths.network == nil {
		return nil, nil
	}
	return h.paths.openPreferred(ctx, id, name, proto)
}

func (h *businessHost) BusinessEstablished(s network.Stream) func() {
	diagnosticsDone := h.paths.runtime.diagnostics.trackBusiness(s)
	businessDone := h.paths.noteBusiness(s)
	return sync.OnceFunc(func() {
		diagnosticsDone()
		businessDone()
	})
}

type preferredStream struct {
	network.Stream
	done func()
}

func (s *preferredStream) Close() error {
	defer s.done()
	return s.Stream.Close()
}

func (s *preferredStream) Reset() error {
	defer s.done()
	return s.Stream.Reset()
}

func (s *preferredStream) ResetWithError(code network.StreamErrorCode) error {
	defer s.done()
	return s.Stream.ResetWithError(code)
}

func (m *pathManager) openPreferred(ctx context.Context, id peer.ID, name string, proto protocol.ID) (network.Stream, error) {
	m.mu.Lock()
	p := m.peers[id]
	if p == nil || p.preferred == nil || (name != "" && p.name != name) {
		m.mu.Unlock()
		return nil, nil
	}
	path := p.preferred
	if path.conn.IsClosed() {
		m.failLocked(p, path, "closed")
		m.mu.Unlock()
		return nil, p2pstream.ErrFallback
	}
	if !m.localAuthorized() {
		m.drainLocked(p, path, "identity_failed")
		m.mu.Unlock()
		m.closePath(path.conn)
		return nil, pathFailure("identity_failed")
	}
	if rec, ok := m.runtime.registry.get(p.name); ok && rec.PeerID != id.String() {
		m.drainLocked(p, path, "stale")
		m.mu.Unlock()
		return nil, pathFailure("stale")
	}
	if err := m.checkPathRoute(path.candidate); err != nil {
		m.drainLocked(p, path, "unsafe_route")
		m.mu.Unlock()
		return nil, p2pstream.ErrFallback
	}
	path.inFlight++
	m.mu.Unlock()

	release := sync.OnceFunc(func() {
		m.mu.Lock()
		path.inFlight--
		closeNow := m.maybeReleaseLocked(p, path)
		m.mu.Unlock()
		if closeNow {
			m.closePath(path.conn)
		}
	})
	s, err := m.network.NewStreamOnConn(ctx, path.conn, proto)
	if err == nil && s.Conn() != path.conn {
		_ = s.Reset()
		err = pathFailure("identity_failed")
	}
	if err == nil {
		m.mu.Lock()
		path.lastSent = m.now()
		m.mu.Unlock()
		return &preferredStream{Stream: s, done: release}, nil
	}
	release()
	reason := pathReason(err, "path_error")
	var streamErr *network.StreamError
	var connErr *network.ConnError
	if errors.As(err, &streamErr) && streamErr.ErrorCode == network.StreamGated ||
		errors.As(err, &connErr) && connErr.ErrorCode == network.ConnGated {
		reason = "denied"
	}
	if reason == "denied" || reason == "identity_failed" {
		m.mu.Lock()
		if p.preferred == path {
			if id, err := m.verifyBaseline(path.baseline, p.id, p.name); err == nil {
				p.blocked, p.blockStamp = reason, m.peerAuthorization(p, id.Serial, m.policy)
			}
			m.drainLocked(p, path, reason)
		}
		m.mu.Unlock()
		return nil, fmt.Errorf("preferred path declined: %w", err)
	}
	if reason == "resource_limit" || ctx.Err() != nil {
		return nil, err
	}
	m.mu.Lock()
	if p.preferred == path {
		m.failLocked(p, path, reason)
	}
	m.mu.Unlock()
	m.signal()
	return nil, p2pstream.ErrFallback
}

func (m *pathManager) noteBusiness(s network.Stream) func() {
	if m.network == nil || s.Stat().Direction != network.DirOutbound {
		return func() {}
	}
	c := s.Conn()
	now := m.now()
	m.mu.Lock()
	if isManagedPath(c) {
		if p := m.peers[c.RemotePeer()]; p != nil && p.preferred != nil && p.preferred.conn == c {
			p.preferred.lastUse = now
			if !p.preferred.used {
				p.preferred.used = true
				m.metrics.hits.Inc()
			}
			m.updateHistoryLocked(p.preferred.taskID, func(task *webui.PathTask) {
				if task.UsedAt.IsZero() {
					task.Status, task.UsedAt = "used", now
				}
			})
		}
		m.mu.Unlock()
		return func() {}
	}
	verified, _, err := m.runtime.verifyConnectedPeerIdentity(c, c.RemotePeer())
	if err != nil {
		m.mu.Unlock()
		return func() {}
	}
	p := m.ensurePeerLocked(c.RemotePeer(), verified.Identity.PeerName)
	if p == nil {
		m.mu.Unlock()
		return func() {}
	}
	evidence := p.ordinary[c]
	evidence.last = now
	evidence.active++
	p.ordinary[c] = evidence
	if p.baseline != c {
		p.baseline = c
		p.eligibleAt = time.Time{}
	}
	p.inputDirty = true
	m.nextSweep = time.Time{}
	m.mu.Unlock()
	m.signal()
	return func() {
		m.mu.Lock()
		if evidence, ok := p.ordinary[c]; ok {
			evidence.active--
			p.ordinary[c] = evidence
		}
		m.mu.Unlock()
	}
}
