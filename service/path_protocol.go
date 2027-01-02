package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"time"

	"pnet/config"
	"pnet/pki"
	"pnet/tunnel"
	"pnet/vpn"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/protocol/ping"
	ms "github.com/multiformats/go-multistream"
	"github.com/quic-go/quic-go"
)

const (
	pathALPN          = "pnet-path/1"
	pathCheckProtocol = "/pnet/path-check/1.0.0"
	pathHello         = byte(1)
	pathEnable        = byte(2)
	pathEnabled       = byte(3)
	pathStop          = byte(4)
	pathRefBytes      = 24
)

func (r *nodeRuntime) verifyPathIdentity(c network.Conn, remote peer.ID) (*pki.VerifyResult, error) {
	var session *quic.Conn
	if !isManagedPath(c) || c.RemotePeer() != remote || c.LocalPeer() != r.host.ID() ||
		c.Stat().Limited || c.ConnState().Transport != "quic-v1" || !c.As(&session) || session == nil {
		return nil, pathFailure("identity_failed")
	}
	state := session.ConnectionState().TLS
	if !state.HandshakeComplete || state.DidResume || state.NegotiatedProtocol != pathALPN {
		return nil, pathFailure("identity_failed")
	}
	return r.verifyPathCertificate(c, remote)
}

func (r *nodeRuntime) verifyPathCertificate(c network.Conn, remote peer.ID) (*pki.VerifyResult, error) {
	certs, err := peerCertificatesFromConn(c)
	if err != nil {
		return nil, pathFailure("identity_failed")
	}
	result, err := pki.VerifyCertificateChain(certs, pki.VerifyOptions{
		CAFiles: r.caFiles, CRLFiles: r.crlFiles, Revocations: r.revocations,
	})
	if err != nil || !result.ChainVerified {
		return nil, pathFailure("identity_failed")
	}
	pub, err := pki.Libp2pPublicKey(certs[0].PublicKey)
	if err != nil {
		return nil, pathFailure("identity_failed")
	}
	derived, err := peer.IDFromPublicKey(pub)
	if err != nil || derived != remote ||
		(result.Identity.PeerID != "" && result.Identity.PeerID != derived.String()) {
		return nil, pathFailure("identity_failed")
	}
	result.Identity.PeerID = remote.String()
	if err := r.authorizeConnIdentity(c, result.Identity); err != nil {
		return nil, pathFailure("denied")
	}
	return result, nil
}

func (m *pathManager) inboundIdentity(c network.Conn) (pki.Identity, error) {
	if c.Stat().Direction != network.DirInbound {
		return pki.Identity{}, pathFailure("identity_failed")
	}
	identity, err := m.runtime.verifyPathIdentity(c, c.RemotePeer())
	if err != nil {
		return pki.Identity{}, err
	}
	if !identity.Identity.HasRole("config-admin") ||
		m.runtime.authorizeInboundCapability(identity.Identity, config.ACLCapControl) != nil {
		return pki.Identity{}, pathFailure("denied")
	}
	return identity.Identity, nil
}

func (m *pathManager) admitInbound(c network.Conn) bool {
	_, err := m.inboundIdentity(c)
	if err != nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	other := m.inbound[c.RemotePeer()]
	if m.ctx == nil || m.ctx.Err() != nil || !m.settings.Accept ||
		(other != nil && !other.conn.IsClosed()) {
		return false
	}
	// Fork already reserves one pending slot per peer and at most four total.
	m.inbound[c.RemotePeer()] = &managedPath{conn: c, since: m.now()}
	return true
}

func (m *pathManager) handleManagedStream(s network.Stream) {
	c := s.Conn()
	if c.Stat().Direction != network.DirInbound {
		_ = s.ResetWithError(network.StreamGated)
		return
	}
	defer s.Close()
	m.mu.Lock()
	in := m.inbound[c.RemotePeer()]
	m.mu.Unlock()
	if in == nil || in.conn != c {
		_ = s.ResetWithError(network.StreamGated)
		return
	}

	_ = s.SetDeadline(time.Now().Add(2 * time.Second))
	mux := ms.NewMultistreamMuxer[protocol.ID]()
	var handler network.StreamHandler
	counted := false
	measuring := false
	mux.AddHandlerWithFunc(pathCheckProtocol, func(id protocol.ID) bool {
		if id != pathCheckProtocol {
			return false
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if !m.settings.Accept || in.draining || in.control != nil || in.checked {
			return false
		}
		in.control = s
		handler = func(s network.Stream) { m.receivePathCheck(in, s) }
		return true
	}, nil)
	mux.AddHandlerWithFunc(ping.ID, func(id protocol.ID) bool {
		if id != ping.ID {
			return false
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if !in.checked || in.draining || !m.settings.Accept || in.measuring {
			return false
		}
		in.measuring = true
		in.lastUse = m.now()
		in.inFlight++
		counted = true
		measuring = true
		handler = pathPingEcho
		return true
	}, nil)
	mux.AddHandlerWithFunc(tunnel.ProtocolID, func(id protocol.ID) bool {
		if id != tunnel.ProtocolID && id != vpn.ProtocolID {
			return false
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if !in.enabled || in.draining || !m.settings.Accept {
			return false
		}
		handler = m.runtime.streamHost.(*businessHost).handler(id)
		if handler == nil {
			return false
		}
		in.inFlight++
		in.lastUse = m.now()
		counted = true
		return true
	}, nil)

	id, _, err := mux.Negotiate(s)
	if counted {
		defer func() {
			m.mu.Lock()
			in.inFlight--
			if measuring {
				in.measuring = false
			}
			m.mu.Unlock()
			m.signal()
		}()
	}
	if err != nil || handler == nil {
		m.mu.Lock()
		check := in.control == s && !in.checked
		m.mu.Unlock()
		if check {
			m.closePath(c)
		}
		_ = s.Reset()
		return
	}
	if err := s.SetProtocol(id); err != nil {
		if id == pathCheckProtocol {
			m.closePath(c)
		}
		_ = s.ResetWithError(network.StreamResourceLimitExceeded)
		return
	}
	_ = s.SetDeadline(time.Time{})
	handler(s)
}

// receivePathCheck handles one challenge and at most one enable per session.
// Keeping the enabled control stream open lets the receiver signal a drain.
func (m *pathManager) receivePathCheck(in *managedPath, s network.Stream) {
	defer func() {
		m.mu.Lock()
		if !in.enabled && m.inbound[in.conn.RemotePeer()] == in {
			delete(m.inbound, in.conn.RemotePeer())
		}
		enabled := in.enabled
		m.mu.Unlock()
		if !enabled {
			m.closePath(in.conn)
		}
	}()

	_ = s.SetDeadline(time.Now().Add(pathTaskTimeout))
	var hello [33 + pathRefBytes]byte
	if _, err := io.ReadFull(s, hello[:]); err != nil || hello[0] != pathHello ||
		bytes.Equal(hello[17:33], make([]byte, 16)) || !validPathConnRef(hello[33:]) {
		_ = s.Reset()
		return
	}
	if _, err := m.inboundIdentity(in.conn); err != nil {
		_ = s.ResetWithError(network.StreamGated)
		return
	}
	var reply [49 + 2*pathRefBytes]byte
	copy(reply[:len(hello)], hello[:])
	nonce := reply[len(hello) : len(hello)+16]
	_, _ = rand.Read(nonce)
	copy(reply[len(hello)+16:], m.runtime.diagnostics.ref(in.conn))
	// The ordered concatenation binds two fresh nonces to this live connection.
	value := append(append([]byte(nil), hello[17:33]...), nonce...)
	m.mu.Lock()
	ok := m.settings.Accept && !in.draining &&
		m.runtime.diagnostics.bind(in.conn, hex.EncodeToString(value))
	in.checked = ok
	m.mu.Unlock()
	if !ok {
		_ = s.Reset()
		return
	}
	if _, err := s.Write(reply[:]); err != nil {
		return
	}

	var enable [17]byte
	if _, err := io.ReadFull(s, enable[:]); err != nil {
		return
	}
	if enable[0] != pathEnable || !bytes.Equal(enable[1:], hello[1:17]) {
		_ = s.Reset()
		return
	}
	m.mu.Lock()
	_, err := m.inboundIdentity(in.conn)
	if err != nil || !m.settings.Accept || in.draining || !m.network.CommitPathConn(in.conn) {
		m.mu.Unlock()
		_ = s.ResetWithError(network.StreamGated)
		return
	}
	in.enabled = true
	in.lastUse = m.now()
	in.controlMu.Lock()
	m.mu.Unlock()
	// Receiver shutdown waits for this ACK before signaling the initiator.
	_ = s.SetWriteDeadline(time.Now().Add(time.Second))
	_, err = s.Write([]byte{pathEnabled})
	_ = s.SetDeadline(time.Time{})
	in.controlMu.Unlock()
	if err != nil {
		m.closePath(in.conn)
		return
	}
	var unexpected [1]byte
	_, err = io.ReadFull(s, unexpected[:])
	if err == nil {
		_ = s.ResetWithError(network.StreamGated)
	}
	// Loss of the control stream stops new receiver-side assignments.
	m.mu.Lock()
	in.draining = true
	if in.drainedAt.IsZero() {
		in.drainedAt = m.now()
	}
	m.mu.Unlock()
	m.signal()
}

func (m *pathManager) newPathCheck(ctx context.Context, c network.Conn) (network.Stream, [16]byte, error) {
	var taskNonce [16]byte
	s, err := m.network.NewStreamOnConn(ctx, c, pathCheckProtocol)
	if err != nil {
		return nil, taskNonce, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = s.Reset()
		}
	}()
	if s.Conn() != c {
		return nil, taskNonce, pathFailure("identity_failed")
	}
	deadline, _ := ctx.Deadline()
	_ = s.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = s.Reset() })
	defer stop()

	var hello [33 + pathRefBytes]byte
	hello[0] = pathHello
	_, _ = rand.Read(hello[1:33])
	copy(hello[33:], m.runtime.diagnostics.ref(c))
	copy(taskNonce[:], hello[1:17])
	if _, err := s.Write(hello[:]); err != nil {
		return nil, taskNonce, err
	}
	var reply [49 + 2*pathRefBytes]byte
	if _, err := io.ReadFull(s, reply[:]); err != nil {
		return nil, taskNonce, err
	}
	nonce := reply[len(hello) : len(hello)+16]
	value := append(append([]byte(nil), hello[17:33]...), nonce...)
	if !bytes.Equal(reply[:len(hello)], hello[:]) || bytes.Equal(nonce, make([]byte, 16)) ||
		!validPathConnRef(reply[len(hello)+16:]) || bytes.Equal(reply[len(hello)+16:], hello[33:]) ||
		!m.runtime.diagnostics.bind(c, hex.EncodeToString(value)) {
		return nil, taskNonce, pathFailure("identity_failed")
	}
	if !stop() || ctx.Err() != nil {
		return nil, taskNonce, ctx.Err()
	}
	keep = true
	return s, taskNonce, nil
}

func validPathConnRef(ref []byte) bool {
	if len(ref) != pathRefBytes {
		return false
	}
	var decoded [pathRefBytes / 2]byte
	n, err := hex.Decode(decoded[:], ref)
	return n == len(decoded) && err == nil
}

func enablePath(ctx context.Context, s network.Stream, nonce [16]byte) error {
	stop := context.AfterFunc(ctx, func() { _ = s.Reset() })
	defer stop()
	enable := append([]byte{pathEnable}, nonce[:]...)
	if _, err := s.Write(enable); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(s, ack[:]); err != nil {
		return err
	}
	if ack[0] != pathEnabled {
		return pathFailure("denied")
	}
	if !stop() || ctx.Err() != nil {
		return ctx.Err()
	}
	return s.SetDeadline(time.Time{})
}

func (m *pathManager) watchReceiver(p *pathPeer, path *managedPath) {
	var signal [1]byte
	_, err := io.ReadFull(path.control, signal[:])
	reason := "path_error"
	if err == nil && signal[0] == pathStop {
		reason = "receiver_disabled"
	}
	if path.conn.IsClosed() || errors.Is(err, network.ErrReset) {
		reason = "closed"
	}
	var connErr *network.ConnError
	if errors.As(err, &connErr) && connErr.ErrorCode == network.ConnGated {
		reason = "denied"
	}
	m.mu.Lock()
	if p.preferred == path {
		switch reason {
		case "denied":
			p.blocked, p.blockStamp = reason, path.authorization
			m.drainLocked(p, path, reason)
		case "receiver_disabled":
			p.next = m.now().Add(time.Minute)
			m.drainLocked(p, path, reason)
		default:
			m.failLocked(p, path, reason)
		}
	}
	m.mu.Unlock()
	m.signal()
}
