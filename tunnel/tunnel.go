// Package tunnel implements the pnet resource-access protocol.
//
// When a caller wants to reach a resource on a remote node it opens a stream
// using tunnelProtocolID and sends a tunnelRequest JSON header. The remote side
// checks ACL, dials the local target, and then performs bidirectional copy.
package tunnel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pnet/config"
	"pnet/internal/idlepressure"
	"pnet/internal/p2pstream"
	"pnet/pki"

	libp2phost "github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	log "github.com/sirupsen/logrus"
)

const ProtocolID = "/pnet/tunnel/1.0.0"

const (
	tunnelHandshakeTimeout = 10 * time.Second
	tunnelRequestMaxBytes  = 4 << 10
	tunnelReclaimIdleAfter = 30 * time.Second
)

// tunnelRequest is the JSON header sent by the dialing side.
type tunnelRequest struct {
	ResourceName string `json:"resource_name"`
}

// tunnelResponse is the JSON header sent back by the serving side.
type tunnelResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type activeTunnelStream struct {
	identity     pki.Identity
	resourceName string
}

// Service manages exposed resources and handles incoming tunnel streams.
type Service struct {
	host      libp2phost.Host
	mu        sync.RWMutex
	resources map[string]config.ResourceConfig
	active    map[network.Stream]activeTunnelStream
	// peerIdentity maps peerid -> identity for access control; provided by the
	// verifiedIdentityProvider from the transport layer.
	peerIdentity func(libp2ppeer.ID) (pki.Identity, bool)
	// authorizer, when non-nil, enforces receiver-side central ACL before per-resource ACL.
	authorizer func(pki.Identity, string) error
	// virtDial, when non-nil, is used to dial virtual addresses (type "virt").
	// It is set via SetVirtDial after VSMgr is initialised in the service layer.
	virtDial func(string) (net.Conn, error)
}

// New creates a Service and registers the tunnel stream handler on the host.
func New(host libp2phost.Host, resources []config.ResourceConfig, peerIdentity func(libp2ppeer.ID) (pki.Identity, bool)) *Service {
	svc := &Service{
		host:         host,
		resources:    make(map[string]config.ResourceConfig, len(resources)),
		active:       make(map[network.Stream]activeTunnelStream),
		peerIdentity: peerIdentity,
	}
	for _, r := range resources {
		svc.resources[r.Name] = r
	}
	host.SetStreamHandler(ProtocolID, svc.handleStream)
	return svc
}

// SetVirtDial configures the callback used to dial virtual addresses
// (resource type "virt", target "@name").  Call this once after VSMgr is
// initialised, before any tunnel streams arrive.
func (s *Service) SetVirtDial(fn func(string) (net.Conn, error)) {
	s.virtDial = fn
}

// SetAuthorizer configures a receiver-side authorizer checked on every incoming
// tunnel stream before per-resource ACL rules.
func (s *Service) SetAuthorizer(fn func(pki.Identity, string) error) {
	s.mu.Lock()
	s.authorizer = fn
	s.mu.Unlock()
}

// EnforceAuthorizer re-evaluates all active inbound tunnel streams against the
// current authorizer and resets any stream that is no longer permitted.
func (s *Service) EnforceAuthorizer() {
	if s == nil {
		return
	}
	s.mu.RLock()
	authorizer := s.authorizer
	if authorizer == nil || len(s.active) == 0 {
		s.mu.RUnlock()
		return
	}
	type activeEntry struct {
		stream network.Stream
		meta   activeTunnelStream
	}
	snapshot := make([]activeEntry, 0, len(s.active))
	for st, meta := range s.active {
		snapshot = append(snapshot, activeEntry{stream: st, meta: meta})
	}
	s.mu.RUnlock()

	for _, item := range snapshot {
		if err := authorizer(item.meta.identity, item.meta.resourceName); err != nil {
			log.WithError(err).WithFields(log.Fields{
				"peer_name": item.meta.identity.PeerName,
				"resource":  item.meta.resourceName,
			}).Warn("pnet tunnel closing active stream due to acl")
			_ = item.stream.Reset()
		}
	}
}

func (s *Service) trackActiveStream(stream network.Stream, identity pki.Identity, resourceName string) func(pki.Identity, string) error {
	s.mu.Lock()
	if s.active == nil {
		s.active = make(map[network.Stream]activeTunnelStream)
	}
	s.active[stream] = activeTunnelStream{identity: identity, resourceName: resourceName}
	authorizer := s.authorizer
	s.mu.Unlock()
	return authorizer
}

func (s *Service) untrackActiveStream(stream network.Stream) {
	s.mu.Lock()
	delete(s.active, stream)
	s.mu.Unlock()
}

// UpdateResources atomically replaces the resource map (called after remote
// config merge).
func (s *Service) UpdateResources(resources []config.ResourceConfig) {
	m := make(map[string]config.ResourceConfig, len(resources))
	for _, r := range resources {
		m[r.Name] = r
	}
	s.mu.Lock()
	s.resources = m
	s.mu.Unlock()
}

// handleStream is the libp2p stream handler for incoming tunnel requests.
func (s *Service) handleStream(stream network.Stream) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(tunnelHandshakeTimeout))
	fields := tunnelStreamLogFields(stream)
	log.WithFields(fields).Debug("pnet tunnel stream accepted")

	remotePeer := stream.Conn().RemotePeer()
	identity, ok := p2pstream.Identity(s.host, stream, s.peerIdentity)
	if !ok {
		log.WithFields(fields).Warn("pnet tunnel peer identity not verified")
		writeTunnelResponse(stream, tunnelResponse{OK: false, Error: "peer identity not verified"}, fields, "peer identity not verified")
		return
	}
	fields["peer_name"] = identity.PeerName

	var req tunnelRequest
	if err := json.NewDecoder(io.LimitReader(stream, tunnelRequestMaxBytes)).Decode(&req); err != nil {
		log.WithFields(fields).WithError(err).Warn("pnet tunnel decode request failed")
		writeTunnelResponse(stream, tunnelResponse{OK: false, Error: fmt.Sprintf("decode request: %v", err)}, fields, "decode request failed")
		return
	}
	_ = stream.SetDeadline(time.Time{})
	req.ResourceName = strings.TrimSpace(req.ResourceName)
	if req.ResourceName == "" {
		log.WithFields(fields).Warn("pnet tunnel empty resource name")
		writeTunnelResponse(stream, tunnelResponse{OK: false, Error: "resource name is required"}, fields, "empty resource name")
		return
	}
	fields["resource"] = req.ResourceName

	s.mu.RLock()
	authorizer := s.authorizer
	s.mu.RUnlock()

	if authorizer != nil {
		if err := authorizer(identity, req.ResourceName); err != nil {
			fields["reason"] = err.Error()
			log.WithFields(fields).Warn("pnet tunnel access denied by acl")
			writeTunnelResponse(stream, tunnelResponse{OK: false, Error: err.Error()}, fields, "access denied")
			return
		}
	}

	s.mu.RLock()
	res, exists := s.resources[req.ResourceName]
	s.mu.RUnlock()
	if !exists {
		log.WithFields(fields).Warn("pnet tunnel resource not found")
		writeTunnelResponse(stream, tunnelResponse{OK: false, Error: fmt.Sprintf("resource %q not found", req.ResourceName)}, fields, "resource not found")
		return
	}

	if err := checkACL(res, identity); err != nil {
		fields["reason"] = err.Error()
		log.WithFields(fields).Warn("pnet tunnel access denied")
		writeTunnelResponse(stream, tunnelResponse{OK: false, Error: err.Error()}, fields, "access denied")
		return
	}

	authorizer = s.trackActiveStream(stream, identity, req.ResourceName)
	defer s.untrackActiveStream(stream)
	if authorizer != nil {
		if err := authorizer(identity, req.ResourceName); err != nil {
			fields["reason"] = err.Error()
			log.WithFields(fields).Warn("pnet tunnel access denied by acl")
			writeTunnelResponse(stream, tunnelResponse{OK: false, Error: err.Error()}, fields, "access denied")
			return
		}
	}

	conn, err := s.dialTarget(res)
	if err != nil {
		log.WithFields(fields).WithError(err).Warn("pnet tunnel dial target failed")
		writeTunnelResponse(stream, tunnelResponse{OK: false, Error: fmt.Sprintf("dial target: %v", err)}, fields, "dial target failed")
		return
	}
	defer conn.Close()

	fields["target"] = res.Target
	if !writeTunnelResponse(stream, tunnelResponse{OK: true}, fields, "ok") {
		return
	}
	done := p2pstream.Established(s.host, stream)
	defer done()

	log.WithFields(fields).Debug("pnet tunnel session started")
	started := time.Now()
	closeReason := biCopyScoped(tunnelIdleScope(network.DirInbound, remotePeer), stream, conn)
	log.WithFields(fields).WithFields(log.Fields{
		"active_tunnels": tunnelIdleManager.Active(),
		"close_reason":   closeReason,
		"duration":       time.Since(started),
	}).Debug("pnet tunnel session closed")
}

// Dial opens a tunnel stream to the remote peer and requests a named resource.
// Returns a net.Conn wrapping the stream for transparent use by callers.
// Relay (limited) connections are allowed so that the tunnel works over
// circuit-relay paths when configured.
func Dial(ctx context.Context, host libp2phost.Host, target libp2ppeer.AddrInfo, peerName, resourceName string) (net.Conn, error) {
	// Allow relay/limited connections so the tunnel can work over circuit-relay.
	ctx = network.WithAllowLimitedConn(ctx, "tunnel")
	scope := tunnelIdleScope(network.DirOutbound, target.ID)
	tunnelIdleManager.ReclaimIdleIfCritical(scope, tunnelReclaimIdleAfter)
	stream, err := p2pstream.Open(ctx, host, target, peerName, ProtocolID)
	if !errors.Is(err, p2pstream.ErrFallback) && isStreamResourceLimitError(err) &&
		tunnelIdleManager.ReclaimIdle(scope, tunnelReclaimIdleAfter) {
		log.WithFields(log.Fields{
			"remote_peer": target.ID.String(),
			"resource":    resourceName,
		}).Warn("pnet tunnel reclaimed idle stream after resource limit; retrying open once")
		stream, err = p2pstream.Open(ctx, host, target, peerName, ProtocolID)
	}
	if err != nil {
		return nil, fmt.Errorf("open tunnel stream: %w", err)
	}
	return dialStream(ctx, host, stream, peerName, resourceName, scope)
}

func dialStream(ctx context.Context, host libp2phost.Host, stream network.Stream, peerName, resourceName, scope string) (net.Conn, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = stream.Reset() })
	fields := tunnelStreamLogFields(stream)
	if peerName != "" {
		fields["peer_name"] = peerName
	}
	fields["resource"] = resourceName
	log.WithFields(fields).Debug("pnet tunnel stream opened")
	if err := json.NewEncoder(stream).Encode(tunnelRequest{ResourceName: resourceName}); err != nil {
		stopCancel()
		log.WithFields(fields).WithError(err).Warn("pnet tunnel send request failed")
		stream.Close()
		return nil, fmt.Errorf("send tunnel request: %w", err)
	}
	var resp tunnelResponse
	decoder := json.NewDecoder(stream)
	if err := decoder.Decode(&resp); err != nil {
		stopCancel()
		log.WithFields(fields).WithFields(tunnelDecodeErrFields(err)).Warn("pnet tunnel read response failed")
		stream.Close()
		return nil, fmt.Errorf("read tunnel response: %w", err)
	}
	reader := bufio.NewReader(io.MultiReader(decoder.Buffered(), stream))
	if delimiter, err := reader.ReadByte(); err != nil || delimiter != '\n' {
		stopCancel()
		stream.Close()
		if err != nil {
			return nil, fmt.Errorf("read tunnel response delimiter: %w", err)
		}
		return nil, fmt.Errorf("invalid tunnel response delimiter 0x%02x", delimiter)
	}
	if !resp.OK {
		stopCancel()
		log.WithFields(fields).WithField("response_error", resp.Error).Warn("pnet tunnel request rejected")
		stream.Close()
		return nil, fmt.Errorf("tunnel request rejected: %s", resp.Error)
	}
	if !stopCancel() {
		stream.Close()
		return nil, ctx.Err()
	}
	_ = stream.SetDeadline(time.Time{})
	log.WithFields(fields).Debug("pnet tunnel response accepted")
	done := p2pstream.Established(host, stream)
	conn := &streamConn{Stream: stream, reader: reader, done: done}
	conn.tracker = tunnelIdleManager.NewScopedTracker(scope, func(error) {
		_ = stream.Close()
		conn.finish.Do(done)
	}, stream)
	tunnelIdleManager.ReclaimIdleIfCritical(scope, tunnelReclaimIdleAfter)
	return conn, nil
}

// checkACL returns nil if identity is allowed to access the resource.
func checkACL(res config.ResourceConfig, identity pki.Identity) error {
	// Deny rules take precedence.
	for _, name := range res.DenyPeerNames {
		if strings.EqualFold(name, identity.PeerName) {
			return fmt.Errorf("peername %q is denied", identity.PeerName)
		}
	}
	for _, deniedGroup := range res.DenyGroups {
		for _, g := range identity.Groups {
			if strings.EqualFold(deniedGroup, g) {
				return fmt.Errorf("group %q is denied", g)
			}
		}
	}
	// Allow rules: if non-empty, peer must match at least one.
	if len(res.AllowedPeerNames) > 0 || len(res.AllowedGroups) > 0 {
		nameAllowed := false
		for _, name := range res.AllowedPeerNames {
			if strings.EqualFold(name, identity.PeerName) {
				nameAllowed = true
				break
			}
		}
		groupAllowed := false
		for _, allowedGroup := range res.AllowedGroups {
			for _, g := range identity.Groups {
				if strings.EqualFold(allowedGroup, g) {
					groupAllowed = true
					break
				}
			}
			if groupAllowed {
				break
			}
		}
		if !nameAllowed && !groupAllowed {
			return fmt.Errorf("peername %q / groups %v not in allowed list", identity.PeerName, identity.Groups)
		}
	}
	return nil
}

// dialTarget connects to the resource's local target according to its type.
func (s *Service) dialTarget(res config.ResourceConfig) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	switch strings.ToLower(res.Type) {
	case "tcp":
		var d net.Dialer
		return d.DialContext(ctx, "tcp", res.Target)
	case "unix":
		var d net.Dialer
		return d.DialContext(ctx, "unix", res.Target)
	case "virt":
		if s.virtDial == nil {
			return nil, fmt.Errorf("resource type %q requires virtnet (call SetVirtDial after InitVSMgr)", res.Type)
		}
		return s.virtDial(res.Target)
	default:
		return nil, fmt.Errorf("unsupported resource type %q", res.Type)
	}
}

func biCopy(a, b io.ReadWriter) string {
	return biCopyScoped("", a, b)
}

func biCopyScoped(scope string, a, b io.ReadWriter) string {
	if left, ok := a.(deadlineReadWriter); ok {
		if right, ok := b.(deadlineReadWriter); ok {
			return copyWithIdleTimeoutScoped(scope, left, right)
		}
	}
	done := make(chan error, 2)
	go copyOneWay(a, b, done)
	go copyOneWay(b, a, done)
	firstErr := <-done
	if firstErr != nil {
		closeReadWriter(a)
		closeReadWriter(b)
	}
	<-done
	if firstErr != nil {
		return "copy_error"
	}
	return "eof"
}

func copyOneWay(dst io.Writer, src io.Reader, done chan<- error) {
	_, err := io.Copy(dst, src)
	if err == nil {
		closeWrite(dst)
	}
	done <- err
}

type deadlineReadWriter interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
}

var (
	tunnelIdleManager = idlepressure.NewManager()
	tunnelIdleTimeout = 10 * time.Minute
)

type idleDeadlineReadWriter struct {
	deadlineReadWriter
	tracker *idlepressure.Tracker
}

func (rw idleDeadlineReadWriter) Read(p []byte) (int, error) {
	n, err := rw.deadlineReadWriter.Read(p)
	if n > 0 {
		rw.tracker.Touch()
	}
	rw.tracker.CloseOnTimeout(err)
	return n, err
}

func (rw idleDeadlineReadWriter) Write(p []byte) (int, error) {
	n, err := rw.deadlineReadWriter.Write(p)
	if n > 0 {
		rw.tracker.Touch()
	}
	rw.tracker.CloseOnTimeout(err)
	return n, err
}

func copyWithIdleTimeout(left, right deadlineReadWriter) string {
	return copyWithIdleTimeoutScoped("", left, right)
}

func copyWithIdleTimeoutScoped(scope string, left, right deadlineReadWriter) string {
	var idleTimedOut atomic.Bool
	tracker := tunnelIdleManager.NewScopedTracker(scope, func(error) {
		idleTimedOut.Store(true)
		_ = left.Close()
		_ = right.Close()
	}, left, right)
	defer tracker.Close()
	tunnelIdleManager.ReclaimIdleIfCritical(scope, tunnelReclaimIdleAfter)
	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(idleDeadlineReadWriter{deadlineReadWriter: left, tracker: tracker}, idleDeadlineReadWriter{deadlineReadWriter: right, tracker: tracker})
		if err == nil {
			closeWrite(left)
		}
		done <- err
	}()
	go func() {
		_, err := io.Copy(idleDeadlineReadWriter{deadlineReadWriter: right, tracker: tracker}, idleDeadlineReadWriter{deadlineReadWriter: left, tracker: tracker})
		if err == nil {
			closeWrite(right)
		}
		done <- err
	}()
	firstErr := <-done
	if firstErr != nil {
		_ = left.Close()
		_ = right.Close()
	}
	<-done
	if idleTimedOut.Load() {
		return "idle_timeout"
	}
	if firstErr != nil {
		return "copy_error"
	}
	return "eof"
}

func closeWrite(v any) {
	if cw, ok := v.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func closeReadWriter(v any) {
	if closer, ok := v.(io.Closer); ok {
		_ = closer.Close()
	}
}

func ConfigureIdlePolicy(streamBudget int, normalTimeout, pressureTimeout, criticalTimeout time.Duration, pressureRatio, criticalRatio float64) {
	tunnelIdleTimeout = normalTimeout
	tunnelIdleManager.Configure(idlepressure.Policy{
		NormalTimeout:     normalTimeout,
		PressureTimeout:   pressureTimeout,
		CriticalTimeout:   criticalTimeout,
		PressureThreshold: max(1, int(math.Ceil(float64(streamBudget)*pressureRatio))),
		CriticalThreshold: max(1, int(math.Ceil(float64(streamBudget)*criticalRatio))),
	})
}

func writeTunnelResponse(stream network.Stream, v tunnelResponse, fields log.Fields, reason string) bool {
	if err := json.NewEncoder(stream).Encode(v); err != nil {
		log.WithFields(fields).WithFields(tunnelDecodeErrFields(err)).Warn("pnet tunnel write response failed")
		return false
	}
	entry := log.WithFields(fields)
	if v.OK {
		entry.Info("pnet tunnel response sent")
	} else {
		entry.WithFields(log.Fields{"response_error": v.Error, "response_reason": reason}).Warn("pnet tunnel rejection sent")
	}
	return true
}

func tunnelStreamLogFields(stream network.Stream) log.Fields {
	conn := stream.Conn()
	stat := stream.Stat()
	connStat := conn.Stat()
	return log.Fields{
		"stream_id":        stream.ID(),
		"protocol":         stream.Protocol(),
		"remote_peer":      conn.RemotePeer().String(),
		"remote_addr":      conn.RemoteMultiaddr().String(),
		"local_addr":       conn.LocalMultiaddr().String(),
		"direction":        stat.Direction.String(),
		"limited":          connStat.Limited,
		"conn_num_streams": connStat.NumStreams,
		"transport":        conn.ConnState().Transport,
		"security":         conn.ConnState().Security,
		"muxer":            conn.ConnState().StreamMultiplexer,
	}
}

func tunnelDecodeErrFields(err error) log.Fields {
	fields := log.Fields{"error_type": fmt.Sprintf("%T", err)}
	var streamErr *network.StreamError
	if errors.As(err, &streamErr) {
		fields["stream_reset_code"] = fmt.Sprintf("0x%x", uint32(streamErr.ErrorCode))
		fields["stream_reset_code_num"] = uint32(streamErr.ErrorCode)
		fields["stream_reset_remote"] = streamErr.Remote
		if streamErr.TransportError != nil {
			fields["stream_transport_error"] = streamErr.TransportError.Error()
		}
	}
	return fields
}

// streamConn wraps a network.Stream to implement net.Conn.
type streamConn struct {
	network.Stream
	reader  io.Reader
	tracker *idlepressure.Tracker
	close   sync.Once
	finish  sync.Once
	done    func()
}

func (s *streamConn) Read(p []byte) (int, error) {
	n, err := s.reader.Read(p)
	if n > 0 {
		s.tracker.Touch()
	}
	s.tracker.CloseOnTimeout(err)
	return n, err
}

func (s *streamConn) Write(p []byte) (int, error) {
	n, err := s.Stream.Write(p)
	if n > 0 {
		s.tracker.Touch()
	}
	s.tracker.CloseOnTimeout(err)
	return n, err
}

func (s *streamConn) Close() error {
	var err error
	s.close.Do(func() {
		s.tracker.Close()
		err = s.Stream.Close()
		if s.done != nil {
			s.finish.Do(s.done)
		}
	})
	return err
}

func (s *streamConn) LocalAddr() net.Addr  { return fakeAddr("libp2p") }
func (s *streamConn) RemoteAddr() net.Addr { return fakeAddr("libp2p") }

func tunnelIdleScope(direction network.Direction, peerID libp2ppeer.ID) string {
	return direction.String() + ":" + peerID.String()
}

func isStreamResourceLimitError(err error) bool {
	if errors.Is(err, network.ErrResourceLimitExceeded) {
		return true
	}
	var streamErr *network.StreamError
	return errors.As(err, &streamErr) && streamErr.ErrorCode == network.StreamResourceLimitExceeded
}

type fakeAddr string

func (f fakeAddr) Network() string { return string(f) }
func (f fakeAddr) String() string  { return string(f) }
