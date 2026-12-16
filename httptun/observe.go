package httptun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"pnet/config"

	log "github.com/sirupsen/logrus"
)

// SessionStatsConfig controls periodic summaries for one client or server.
type SessionStatsConfig struct {
	Enabled  bool
	Interval time.Duration
}

func (c *SessionStatsConfig) setDefaults() error {
	if c.Interval < 0 {
		return fmt.Errorf("session_stats.interval must be a positive duration")
	}
	if c.Interval == 0 {
		c.Interval = config.DefaultHTTPTunStatsInterval
	}
	return nil
}

type endKind string

const (
	endNormal      endKind = "normal"
	endStopped     endKind = "service_stop"
	endActiveClose endKind = "active_close"
	endLocal       endKind = "local"
	endTarget      endKind = "target"
	endTimeout     endKind = "timeout"
	endProtocol    endKind = "protocol"
	endHTTPStatus  endKind = "http_status"
	endTransport   endKind = "transport"
	endCanceled    endKind = "request_canceled"
	endPeerReset   endKind = "peer_reset"
	endGoAway      endKind = "goaway"
	endConnClosing endKind = "connection_closing"
	endConnClosed  endKind = "connection_closed"
)

type sessionCause struct {
	stage, reason string
	kind          endKind
	at            time.Time
	route         observedRoute
	duringDown    bool
}

func (c sessionCause) abnormal() bool {
	switch c.kind {
	case endNormal, endStopped, endActiveClose, endGoAway:
		return false
	default:
		return true
	}
}

type httpOperation uint8

const (
	opOpen httpOperation = iota
	opUp
	opDown
	opClose
	operationCount
)

var statusFields = [operationCount]string{"open_status", "up_status", "down_status", "close_status"}

type rotationObservation struct {
	start, frame, eof, next, headers, ping time.Time
}

type rotationStep uint8

const (
	rotateStart rotationStep = iota
	rotateFrame
	rotateEOF
	rotateNext
	rotateHeaders
	rotatePing
)

type sessionSnapshot struct {
	idHash                  string
	started, ended          time.Time
	cause                   sessionCause
	route, socket           observedRoute
	routeMixed, routeUnseen bool
	requested               netip.Addr
	status                  [operationCount]int
	connClosing, connClosed bool
	h3DialFailure           string
	localWritePending       bool

	upBytes, downBytes           uint64
	uploads, acks                uint64
	rotateAttempts, rotations    uint64
	rebound                      uint64
	lastData, lastFrame, lastAck time.Time
	lastFrameType                FrameType
	ackDelay                     time.Duration
	rotation                     rotationObservation

	downSince    time.Time
	downExposure time.Duration
	established  bool
	downFinished bool
}

type sessionObservation struct {
	reporter *sessionReporter
	mu       sync.Mutex
	v        sessionSnapshot
	reported bool
}

func (s *sessionObservation) setID(id string) {
	if s == nil {
		return
	}
	hash := sha256.Sum256([]byte(id))
	s.mu.Lock()
	s.v.idHash = hex.EncodeToString(hash[:12])
	s.mu.Unlock()
}

func (s *sessionObservation) first(cause sessionCause) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.firstLocked(cause)
}

func (s *sessionObservation) firstLocked(cause sessionCause) {
	if s.v.cause.kind == "" && s.v.ended.IsZero() {
		cause.at = time.Now()
		cause.duringDown = s.v.established && !s.v.downFinished
		s.v.cause = cause
	}
}

func (s *sessionObservation) closing(owner context.Context, cause sessionCause, closing, closed bool) {
	if s == nil || owner.Err() != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v.ended.IsZero() {
		s.v.connClosing = s.v.connClosing || closing
		s.v.connClosed = s.v.connClosed || closed
		s.firstLocked(cause)
	}
}

func (s *sessionObservation) connectionState(closing, closed bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v.connClosing = s.v.connClosing || closing
	s.v.connClosed = s.v.connClosed || closed
}

func (s *sessionObservation) h3Fallback(err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, s.v.h3DialFailure = classifyHTTPError(err)
}

func (s *sessionObservation) seal(cause sessionCause) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.v.ended.IsZero() {
		return
	}
	s.firstLocked(cause)
	s.v.ended = time.Now()
	s.endDownLocked(s.v.ended)
}

func (s *sessionObservation) report() (sessionSnapshot, bool) {
	s.mu.Lock()
	if s.reported || s.v.ended.IsZero() {
		s.mu.Unlock()
		return sessionSnapshot{}, false
	}
	s.reported = true
	v := s.v
	s.mu.Unlock()
	s.reporter.reportEnd(v)
	return v, true
}

func (s *sessionObservation) status(op httpOperation, status int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v.ended.IsZero() {
		s.v.status[op] = status
	}
}

func (s *sessionObservation) frame(typ FrameType) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v.ended.IsZero() {
		s.v.lastFrame, s.v.lastFrameType = time.Now(), typ
	}
}

func (s *sessionObservation) data(op httpOperation, n int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v.ended.IsZero() {
		s.dataLocked(op, n, time.Now())
	}
}

func (s *sessionObservation) dataLocked(op httpOperation, n int, now time.Time) {
	if n == 0 {
		return
	}
	s.v.lastData = now
	if op == opUp {
		s.v.upBytes += uint64(n)
		s.reporter.upBytes.Add(uint64(n))
	} else {
		s.v.downBytes += uint64(n)
		s.reporter.downBytes.Add(uint64(n))
	}
}

func (s *sessionObservation) upload() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v.ended.IsZero() {
		s.v.uploads++
		s.reporter.uploads.Add(1)
	}
}

func (s *sessionObservation) ack(n int, started time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v.ended.IsZero() {
		now := time.Now()
		s.v.lastAck, s.v.lastFrame, s.v.lastFrameType = now, now, FrameACK
		s.v.ackDelay = now.Sub(started)
		s.v.acks++
		s.reporter.acks.Add(1)
		s.dataLocked(opUp, n, now)
	}
}

func (s *sessionObservation) rotation(step rotationStep) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.v.ended.IsZero() {
		return
	}
	now := time.Now()
	r := &s.v.rotation
	switch step {
	case rotateStart:
		*r = rotationObservation{start: now}
		s.v.rotateAttempts++
	case rotateFrame:
		r.frame = now
		if s.reporter.role == "server" {
			s.v.rotations++
			s.reporter.rotations.Add(1)
		}
	case rotateEOF:
		r.eof = now
		s.v.rotations++
		s.reporter.rotations.Add(1)
	case rotateNext:
		if !r.frame.IsZero() && r.next.IsZero() {
			r.next = now
		}
	case rotateHeaders:
		if !r.next.IsZero() && r.headers.IsZero() {
			r.headers = now
		}
	case rotatePing:
		if !r.headers.IsZero() && r.ping.IsZero() {
			r.ping = now
			s.v.rebound++
			s.reporter.rebound.Add(1)
		}
	}
}

func (s *sessionObservation) downPing() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v.established = true
	s.v.downSince = time.Now()
}

func (s *sessionObservation) endDown() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endDownLocked(time.Now())
}

func (s *sessionObservation) finishDownload() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.v.downFinished = true
	s.mu.Unlock()
}

func (s *sessionObservation) endDownLocked(now time.Time) {
	if s.v.downSince.IsZero() {
		return
	}
	if at := s.v.cause.at; !at.IsZero() && at.Before(now) {
		now = at
	}
	s.v.downExposure += max(0, now.Sub(s.v.downSince))
	s.v.downSince = time.Time{}
}

func (s *sessionObservation) localWriting(writing bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v.cause.kind == "" {
		s.v.localWritePending = writing
	}
}

const anomalyInfoInterval = 10 * time.Second

var sessionReporterIDs atomic.Uint64

type sessionReporter struct {
	role     string
	instance uint64
	cfg      SessionStatsConfig

	active                               atomic.Int64
	started, ended, abnormal, suppressed atomic.Uint64
	upBytes, downBytes, uploads, acks    atomic.Uint64
	rotations, rebound                   atomic.Uint64

	mu       sync.Mutex
	nextInfo time.Time
}

func newSessionReporter(role string, cfg SessionStatsConfig) *sessionReporter {
	return &sessionReporter{role: role, cfg: cfg, instance: sessionReporterIDs.Add(1)}
}

func (r *sessionReporter) begin() *sessionObservation {
	r.started.Add(1)
	r.active.Add(1)
	return &sessionObservation{reporter: r, v: sessionSnapshot{started: time.Now()}}
}

func (r *sessionReporter) entry() *log.Entry {
	return log.WithFields(log.Fields{"side": r.role, "instance": r.instance})
}

func (r *sessionReporter) reportEnd(v sessionSnapshot) {
	r.ended.Add(1)
	r.active.Add(-1)
	level := log.DebugLevel
	if v.cause.abnormal() {
		r.abnormal.Add(1)
		r.mu.Lock()
		now := time.Now()
		if !now.Before(r.nextInfo) {
			level = log.InfoLevel
			r.nextInfo = now.Add(anomalyInfoInterval)
		} else {
			r.suppressed.Add(1)
		}
		r.mu.Unlock()
	}
	if log.IsLevelEnabled(level) {
		r.entry().WithFields(v.logFields(r.role)).Log(level, "httptun session ended")
	}
}

func (r *sessionReporter) run(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.entry().WithFields(log.Fields{
				"active": r.active.Load(), "started": r.started.Load(), "ended": r.ended.Load(),
				"abnormal": r.abnormal.Load(), "info_suppressed": r.suppressed.Load(),
				"up_bytes": r.upBytes.Load(), "down_bytes": r.downBytes.Load(),
				"uploads": r.uploads.Load(), "acks": r.acks.Load(),
				"rotations": r.rotations.Load(), "rotation_rebound": r.rebound.Load(),
			}).Info("httptun session stats")
		}
	}
}

func (v sessionSnapshot) logFields(role string) log.Fields {
	edge := v.route
	if v.routeUnseen || v.routeMixed {
		edge.ip, edge.source = netip.Addr{}, ""
	}
	fields := log.Fields{
		"sid_hash": valueOrUnknown(v.idHash), "protocol": v.route.protocol.String(),
		"edge_ip": ipOrUnknown(edge.ip), "edge_source": valueOrUnknown(edge.source),
		"first_stage": v.cause.stage, "end_type": v.cause.kind,
		"duration_ms": v.ended.Sub(v.started).Milliseconds(),
		"up_bytes":    v.upBytes, "down_bytes": v.downBytes, "uploads": v.uploads, "acks": v.acks,
		"rotation_attempts": v.rotateAttempts, "rotations": v.rotations, "rotation_rebound": v.rebound,
	}
	if v.cause.reason != "" {
		fields["end_detail"] = v.cause.reason
	}
	if v.requested.IsValid() {
		fields["preferred_ip_requested"] = v.requested.String()
	}
	if v.cause.route.ip.IsValid() {
		fields["failure_edge_ip"] = v.cause.route.ip.String()
	}
	if v.h3DialFailure != "" {
		fields["h3_dial_failure"] = v.h3DialFailure
	}
	if role == "client" {
		if v.socket.protocol == protocolHTTP2 || v.socket.protocol == protocolHTTP3 {
			fields["conn_closing"], fields["conn_closed"] = v.connClosing, v.connClosed
		}
		fields["down_exposure_ms"] = v.downExposure.Milliseconds()
		if v.localWritePending {
			fields["local_write_pending"] = true
		}
	}
	for op, status := range v.status {
		if status != 0 {
			fields[statusFields[op]] = status
		}
	}
	ms := func(field string, from, to time.Time) {
		if !from.IsZero() && !to.IsZero() {
			fields[field] = to.Sub(from).Milliseconds()
		}
	}
	ms("last_data_age_ms", v.lastData, v.ended)
	ms("last_frame_age_ms", v.lastFrame, v.ended)
	ms("last_ack_age_ms", v.lastAck, v.ended)
	ms("first_cause_ms", v.started, v.cause.at)
	if !v.lastFrame.IsZero() {
		fields["last_frame_type"] = frameName(v.lastFrameType)
	}
	if !v.lastAck.IsZero() {
		fields["last_ack_ms"] = v.ackDelay.Milliseconds()
	}
	r := v.rotation
	if role == "server" {
		ms("rotation_flush_ms", r.start, r.frame)
		ms("rotation_rebind_ms", r.frame, r.next)
	} else {
		ms("rotation_eof_ms", r.frame, r.eof)
		ms("rotation_rebind_ms", r.eof, r.next)
	}
	ms("rotation_headers_ms", r.next, r.headers)
	ms("rotation_first_ping_ms", r.headers, r.ping)
	ms("rotation_total_ms", r.start, r.ping)
	if r.ping.IsZero() && !v.cause.at.Before(r.start) {
		ms("rotation_pending_ms", r.start, v.cause.at)
	}
	return fields
}

func frameName(t FrameType) string {
	switch t {
	case FrameData:
		return "DATA"
	case FrameFIN:
		return "FIN"
	case FrameRST:
		return "RST"
	case FramePing:
		return "PING"
	case FrameRotate:
		return "ROTATE"
	case FrameACK:
		return "ACK"
	case FrameAuth:
		return "AUTH"
	default:
		return "unknown"
	}
}

func valueOrUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func ipOrUnknown(ip netip.Addr) string {
	if !ip.IsValid() {
		return "unknown"
	}
	return ip.String()
}
