package httptun

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	controlBodyLimit     = 16 << 10
	frameWriteTimeout    = 10 * time.Second
	rotationWriteTimeout = 5 * time.Second
	shortReadTimeout     = 20 * time.Second
)

var tokenEncoding = base64.RawURLEncoding.Strict()

type ContextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type ServerConfig struct {
	TunnelPath         string
	AuthToken          string
	AllowTargets       []string
	SessionIdleTimeout time.Duration
	MaxFrameSize       int
	MaxUploadSize      int
	MaxSessions        int
	DialTimeout        time.Duration
	UploadTimeout      time.Duration
	RotateInterval     time.Duration
	Dialer             ContextDialer
	SessionStats       SessionStatsConfig

	bindTimeout  time.Duration
	rotateGrace  time.Duration
	pingInterval time.Duration
}

type OpenRequest struct {
	AuthToken string `json:"auth_token,omitempty"`
	Target    string `json:"target"`
}

type OpenResponse struct {
	SessionID        string `json:"session_id"`
	SessionSecret    string `json:"session_secret"`
	DownToken        string `json:"down_token"`
	MaxFrameSize     int    `json:"max_frame_size"`
	MaxUploadSize    int    `json:"max_upload_size"`
	CoalesceMS       int64  `json:"coalesce_ms"`
	RotateIntervalMS int64  `json:"rotate_interval_ms"`
	RotateGraceMS    int64  `json:"rotate_grace_ms"`
	PingIntervalMS   int64  `json:"ping_interval_ms"`
	IdleTimeoutMS    int64  `json:"idle_timeout_ms"`
}

type Server struct {
	cfg      ServerConfig
	basePath string
	authHash [sha256.Size]byte
	targets  map[string]struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	reporter *sessionReporter
	statsWG  sync.WaitGroup

	mu       sync.Mutex
	sessions map[string]*session
	slots    int
}

func NewServer(cfg ServerConfig) (*Server, error) {
	base := tunnelBasePath(cfg.TunnelPath)
	if base == "/" {
		return nil, fmt.Errorf("tunnel path is required")
	}
	targets := make(map[string]struct{}, len(cfg.AllowTargets))
	for _, raw := range cfg.AllowTargets {
		if target := strings.TrimSpace(raw); target != "" {
			targets[target] = struct{}{}
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("allow targets must not be empty")
	}
	if err := setSizeDefaults(&cfg.MaxFrameSize, &cfg.MaxUploadSize); err != nil {
		return nil, err
	}
	if err := cfg.SessionStats.setDefaults(); err != nil {
		return nil, err
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 512
	}
	if cfg.SessionIdleTimeout <= 0 {
		cfg.SessionIdleTimeout = 180 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 8 * time.Second
	}
	if cfg.UploadTimeout == 0 {
		cfg.UploadTimeout = shortReadTimeout
	}
	if cfg.UploadTimeout < 0 || cfg.UploadTimeout > 10*time.Minute {
		return nil, fmt.Errorf("upload timeout must be > 0 and <= 10m")
	}
	if cfg.RotateInterval <= 0 {
		cfg.RotateInterval = 75 * time.Second
	}
	if cfg.bindTimeout <= 0 {
		cfg.bindTimeout = 10 * time.Second
	}
	if cfg.rotateGrace <= 0 {
		cfg.rotateGrace = 5 * time.Second
	}
	if cfg.pingInterval <= 0 {
		cfg.pingInterval = 15 * time.Second
	}
	if cfg.Dialer == nil {
		cfg.Dialer = &net.Dialer{Timeout: cfg.DialTimeout}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg: cfg, basePath: base, authHash: sha256.Sum256([]byte(cfg.AuthToken)),
		targets: targets, ctx: ctx, cancel: cancel, sessions: make(map[string]*session),
		reporter: newSessionReporter("server", cfg.SessionStats),
	}
	if cfg.SessionStats.Enabled {
		s.statsWG.Go(func() { s.reporter.run(ctx) })
	}
	return s, nil
}

func tunnelBasePath(path string) string {
	return "/" + strings.Trim(strings.TrimSpace(path), "/")
}

func setSizeDefaults(frame, upload *int) error {
	if *frame == 0 {
		*frame = defaultFrameSize
	}
	if *frame < 1 || *frame > maxFrameSizeLimit {
		return fmt.Errorf("max_frame_size must be between 1 and %d", maxFrameSizeLimit)
	}
	if *upload == 0 {
		*upload = defaultUploadSize
	}
	if *upload < minUploadSize || *upload > maxUploadSize {
		return fmt.Errorf("max_upload_size must be between %d and %d", minUploadSize, maxUploadSize)
	}
	return nil
}

func (s *Server) Close() {
	s.cancel()
	s.mu.Lock()
	sessions := make([]*session, 0, len(s.sessions))
	for _, x := range s.sessions {
		sessions = append(sessions, x)
	}
	s.mu.Unlock()
	for _, x := range sessions {
		x.close(sessionCause{stage: "session", kind: endStopped})
	}
	s.statsWG.Wait()
}

// LogInstance identifies this server in session logs.
func (s *Server) LogInstance() uint64 { return s.reporter.instance }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path, ok := strings.CutPrefix(r.URL.Path, s.basePath+"/")
	if !ok || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store, no-transform")
	if path == "open" {
		switch r.Method {
		case http.MethodPost:
			s.handleOpen(w, r)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}
	parts := strings.Split(path, "/")
	switch {
	case len(parts) == 3 && parts[0] == "down" && r.Method == http.MethodGet:
		s.withSession(w, parts[1], func(x *session) { s.handleDown(w, r, x, parts[2]) })
	case len(parts) == 3 && parts[0] == "up" && r.Method == http.MethodPost:
		s.withSession(w, parts[1], func(x *session) { s.handleUp(w, r, x, parts[2]) })
	case len(parts) == 2 && parts[0] == "close" && r.Method == http.MethodPost:
		s.withSession(w, parts[1], func(x *session) { s.handleClose(w, r, x) })
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) withSession(w http.ResponseWriter, id string, handle func(*session)) {
	s.mu.Lock()
	x := s.sessions[id]
	s.mu.Unlock()
	if x == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	handle(x)
}

func (s *Server) handleOpen(w http.ResponseWriter, r *http.Request) {
	observation := s.reporter.begin()
	published := false
	defer func() {
		if !published {
			observation.seal(sessionCause{stage: "open", kind: endTransport})
			observation.report()
		}
	}()
	reject := func(status int, stage string, kind endKind, reason string) {
		observation.serverHTTP(r, opOpen, status)
		observation.first(sessionCause{stage: stage, kind: kind, reason: reason})
		w.WriteHeader(status)
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(shortReadTimeout))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, controlBodyLimit))
	var req OpenRequest
	if err != nil || json.Unmarshal(body, &req) != nil {
		kind, reason := endProtocol, "invalid_open_request"
		if err != nil {
			kind, reason = classifyHTTPError(err)
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				kind, reason = endProtocol, "body_limit"
			}
		}
		reject(http.StatusBadRequest, "open_body", kind, reason)
		return
	}
	hash := sha256.Sum256([]byte(req.AuthToken))
	if s.cfg.AuthToken != "" && subtle.ConstantTimeCompare(hash[:], s.authHash[:]) != 1 {
		reject(http.StatusUnauthorized, "open_auth", endHTTPStatus, "")
		return
	}
	target := strings.TrimSpace(req.Target)
	if _, ok := s.targets[target]; !ok {
		reject(http.StatusForbidden, "open_target", endHTTPStatus, "")
		return
	}

	s.mu.Lock()
	if s.ctx.Err() != nil || s.slots >= s.cfg.MaxSessions {
		kind, reason := endHTTPStatus, "session_limit"
		if s.ctx.Err() != nil {
			kind, reason = endStopped, ""
		}
		s.mu.Unlock()
		reject(http.StatusServiceUnavailable, "open_admission", kind, reason)
		return
	}
	s.slots++
	s.mu.Unlock()
	defer func() {
		if !published {
			s.mu.Lock()
			s.slots--
			s.mu.Unlock()
		}
	}()

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.DialTimeout)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	network := "tcp"
	if strings.HasPrefix(target, "/") {
		network = "unix"
	}
	conn, err := s.cfg.Dialer.DialContext(ctx, network, target)
	if err != nil {
		kind := endTarget
		if s.ctx.Err() != nil {
			kind = endStopped
		} else if r.Context().Err() != nil {
			kind = endCanceled
		}
		reject(http.StatusBadGateway, "open_target_dial", kind, ioReason(err))
		return
	}
	var id [16]byte
	rand.Read(id[:])
	x := &session{id: tokenEncoding.EncodeToString(id[:]), conn: conn, server: s, nextSeq: 1, observation: observation}
	rand.Read(x.secret[:])
	rand.Read(x.token[:])
	x.ctx, x.cancel = context.WithCancel(context.Background())

	s.mu.Lock()
	if s.ctx.Err() != nil || ctx.Err() != nil {
		kind := endTimeout
		if s.ctx.Err() != nil {
			kind = endStopped
		} else if r.Context().Err() != nil {
			kind = endCanceled
		}
		s.mu.Unlock()
		x.cancel()
		_ = conn.Close()
		reject(http.StatusServiceUnavailable, "open_admission", kind, "")
		return
	}
	observation.setID(x.id)
	observation.serverHTTP(r, opOpen, http.StatusOK)
	x.mu.Lock() // Initialize timers before publishing the session.
	x.lastData = time.Now()
	x.bindTimer = time.AfterFunc(s.cfg.bindTimeout, x.checkBinding)
	x.bindUntil = x.lastData.Add(s.cfg.bindTimeout)
	x.idleTimer = time.AfterFunc(s.cfg.SessionIdleTimeout, x.checkIdle)
	s.sessions[x.id] = x
	published = true
	resp := OpenResponse{
		SessionID:     x.id,
		SessionSecret: tokenEncoding.EncodeToString(x.secret[:]),
		DownToken:     tokenEncoding.EncodeToString(x.token[:]),
		MaxFrameSize:  s.cfg.MaxFrameSize, MaxUploadSize: s.cfg.MaxUploadSize,
		CoalesceMS:       2,
		RotateIntervalMS: s.cfg.RotateInterval.Milliseconds(),
		RotateGraceMS:    s.cfg.rotateGrace.Milliseconds(),
		PingIntervalMS:   s.cfg.pingInterval.Milliseconds(),
		IdleTimeoutMS:    s.cfg.SessionIdleTimeout.Milliseconds(),
	}
	s.mu.Unlock()
	x.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = rc.SetWriteDeadline(time.Now().Add(frameWriteTimeout))
	err = json.NewEncoder(w).Encode(resp)
	if err == nil {
		err = rc.Flush()
	}
	if err == nil {
		err = r.Context().Err()
	}
	if err != nil {
		kind, reason := classifyHTTPError(err)
		x.close(sessionCause{stage: "open_response", kind: kind, reason: reason})
	}
}

func readAuth(r io.Reader, x *session) bool {
	f, err := readFrame(r, 0, FrameAuth)
	return err == nil && subtle.ConstantTimeCompare(f.Payload, x.secret[:]) == 1
}

func bodyEnded(r io.Reader) bool {
	return bodyEndError(r) == nil
}

func bodyEndError(r io.Reader) error {
	var extra [1]byte
	n, err := io.ReadFull(r, extra[:])
	if n != 0 {
		return errExtraBody
	}
	if err == io.EOF {
		return nil
	}
	return err
}

// watch joins the callback on exit so it cannot act on a returned ResponseWriter.
func watch(ctx context.Context, f func()) func() bool {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		f()
	})
	var once sync.Once
	var stopped bool
	return func() bool {
		once.Do(func() {
			stopped = stop()
			if !stopped {
				<-done
			}
		})
		return stopped
	}
}

func (s *Server) handleClose(w http.ResponseWriter, r *http.Request, x *session) {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(shortReadTimeout))
	if !readAuth(r.Body, x) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_, err := readFrame(r.Body, 0, FrameRST)
	valid := err == nil && bodyEnded(r.Body)
	if !valid {
		x.observation.serverHTTP(r, opClose, http.StatusBadRequest)
		x.close(sessionCause{stage: "close_request", kind: endProtocol, reason: "invalid_reset"})
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	x.observation.serverHTTP(r, opClose, http.StatusOK)
	x.observation.frame(FrameRST)
	x.close(sessionCause{stage: "close_request", kind: endActiveClose})
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleUp(w http.ResponseWriter, r *http.Request, x *session, rawSeq string) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(shortReadTimeout))
	if !readAuth(r.Body, x) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	x.observation.serverHTTP(r, opUp, 0)
	seq, err := strconv.ParseUint(rawSeq, 10, 64)
	if err != nil || strconv.FormatUint(seq, 10) != rawSeq {
		x.observation.status(opUp, http.StatusBadRequest)
		x.close(sessionCause{stage: "up_sequence", kind: endProtocol, reason: "invalid_sequence"})
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !x.beginUpload(seq) {
		w.WriteHeader(http.StatusConflict)
		return
	}
	success, finishes := false, false
	defer func() {
		x.finishUpload(finishes, success)
	}()
	_ = rc.SetReadDeadline(time.Now().Add(s.cfg.UploadTimeout))
	stopRead := watch(x.ctx, func() { _ = rc.SetReadDeadline(time.Now()) })
	defer stopRead()
	stopRequest := watch(r.Context(), func() {
		x.close(sessionCause{stage: "up_request", kind: endCanceled})
	})
	defer stopRequest()
	body, err := readUploadBody(r, s.cfg.MaxUploadSize)
	if stopRead() && err == nil {
		_ = rc.SetReadDeadline(time.Time{})
	}
	if err != nil {
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			x.observation.status(opUp, http.StatusRequestEntityTooLarge)
			x.observation.first(sessionCause{stage: "up_body", kind: endProtocol, reason: "body_limit"})
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			x.observation.status(opUp, http.StatusBadRequest)
			kind, reason := classifyHTTPError(err)
			x.observation.first(sessionCause{stage: "up_body", kind: kind, reason: reason})
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}
	fin, valid := validateUpload(body, s.cfg.MaxFrameSize)
	if !valid {
		x.observation.status(opUp, http.StatusBadRequest)
		x.observation.first(sessionCause{stage: "up_body", kind: endProtocol, reason: "invalid_upload_frames"})
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if x.ctx.Err() != nil || writeUpload(x, body, fin) != nil {
		x.observation.status(opUp, http.StatusBadGateway)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	stopWrite := watch(x.ctx, func() { _ = rc.SetWriteDeadline(time.Now()) })
	defer stopWrite()
	if err := rc.SetWriteDeadline(time.Now().Add(frameWriteTimeout)); err != nil || x.ctx.Err() != nil {
		if err != nil {
			x.observation.httpFailure(x.ctx, "up_ack_write", err, observedRoute{})
		}
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	var ack [8]byte
	binary.BigEndian.PutUint64(ack[:], seq)
	started := time.Now()
	x.observation.status(opUp, http.StatusOK)
	err = writeFrame(w, FrameACK, ack[:])
	if err == nil {
		err = rc.Flush()
	}
	if err != nil {
		x.observation.httpFailure(x.ctx, "up_ack_write", err, observedRoute{})
		panic(http.ErrAbortHandler)
	}
	if !stopRequest() || r.Context().Err() != nil || !stopWrite() || x.ctx.Err() != nil {
		x.observation.failure(x.ctx, "up_request", endCanceled, "")
		panic(http.ErrAbortHandler)
	}
	x.observation.ack(0, started)
	success, finishes = true, fin
}

func readUploadBody(r *http.Request, limit int) ([]byte, error) {
	limit -= HeaderSize + secretSize
	if r.ContentLength >= 0 {
		size := r.ContentLength - HeaderSize - secretSize
		if size > int64(limit) {
			return nil, &http.MaxBytesError{Limit: int64(limit)}
		}
		if size < 0 {
			return nil, io.ErrUnexpectedEOF
		}
		body := make([]byte, int(size))
		_, err := io.ReadFull(r.Body, body)
		return body, err
	}
	// Grow only as bytes arrive and keep the allocation within the wire limit.
	body := make([]byte, 0, min(4096, limit))
	for {
		at := len(body)
		if at == cap(body) {
			if at == limit {
				var extra [1]byte
				n, err := io.ReadFull(r.Body, extra[:])
				if n != 0 {
					return nil, &http.MaxBytesError{Limit: int64(limit)}
				}
				if err == io.EOF {
					return body, nil
				}
				return nil, err
			}
			bigger := make([]byte, at, min(at*2, limit))
			copy(bigger, body)
			body = bigger
		}
		body = body[:cap(body)]
		n, err := r.Body.Read(body[at:])
		body = body[:at+n]
		switch err {
		case nil:
		case io.EOF:
			return body, nil
		default:
			return nil, err
		}
	}
}

func validateUpload(body []byte, maxFrame int) (fin, valid bool) {
	if len(body) == 0 {
		return false, false
	}
	for len(body) >= HeaderSize {
		typ := FrameType(body[0])
		n := binary.BigEndian.Uint32(body[1:HeaderSize])
		if typ == FrameFIN {
			return true, n == 0 && len(body) == HeaderSize
		}
		if typ != FrameData || !validSize(typ, n, maxFrame) || uint64(n) > uint64(len(body)-HeaderSize) {
			return false, false
		}
		body = body[HeaderSize+int(n):]
	}
	return false, len(body) == 0
}

func writeUpload(x *session, body []byte, fin bool) error {
	for len(body) > HeaderSize {
		x.observation.frame(FrameData)
		if err := x.conn.SetWriteDeadline(time.Now().Add(frameWriteTimeout)); err != nil {
			x.observation.failure(x.ctx, "up_target_write", endTarget, ioReason(err))
			return err
		}
		end := HeaderSize + int(binary.BigEndian.Uint32(body[1:HeaderSize]))
		if err := writeAll(x.conn, body[HeaderSize:end]); err != nil {
			x.observation.failure(x.ctx, "up_target_write", endTarget, ioReason(err))
			return err
		}
		x.touch()
		x.observation.data(opUp, end-HeaderSize)
		body = body[end:]
	}
	if fin {
		x.observation.frame(FrameFIN)
		err := closeWrite(x.conn)
		if err != nil {
			x.observation.failure(x.ctx, "up_target_fin", endTarget, ioReason(err))
		}
		return err
	}
	return nil
}
