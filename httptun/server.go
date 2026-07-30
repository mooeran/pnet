package httptun

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

type ServerConfig struct {
	TunnelPath         string
	AuthToken          string
	AllowTargets       []string
	Mode               string
	SessionIdleTimeout time.Duration
	MaxFrameSize       int
	MaxSessions        int
	DialTimeout        time.Duration
	Dialer             ContextDialer
	// PacketDownloadTimeout controls how long the server blocks waiting for
	// backend data on a packet-mode download request. A longer value reduces
	// the polling frequency seen by an upstream proxy (e.g. Cloudflare).
	// Default: 10s when zero.
	PacketDownloadTimeout time.Duration
	ResumeBufferSize      int
	ResumeGracePeriod     time.Duration
}

type ContextDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

type Server struct {
	cfg            ServerConfig
	basePath       string
	allowTargetSet map[string]struct{}
	sessions       *SessionManager
	dialer         ContextDialer
	openReqMu      sync.Mutex
	openReq        map[string]*openRequestEntry
	openReqOrder   []string
}

const maxTrackedOpenRequestIDs = 2048
const defaultServerResumeBufferSize = 1024 * 1024
const defaultServerResumeMemoryBudget = 64 * 1024 * 1024

func defaultResumeBufferSize(maxSessions, maxFrameSize int) int {
	perSession := defaultServerResumeBufferSize
	if maxSessions > 0 {
		perSession = min(perSession, defaultServerResumeMemoryBudget/maxSessions)
	}
	return max(perSession, maxFrameSize)
}

type openRequestEntry struct {
	inFlight bool
	resp     OpenResponse
}

type OpenRequest struct {
	Version  int    `json:"version"`
	Target   string `json:"target"`
	Mode     string `json:"mode"`
	ClientID string `json:"client_id,omitempty"`
}

type OpenResponse struct {
	Version                 int    `json:"version,omitempty"`
	SessionID               string `json:"session_id"`
	Mode                    string `json:"mode"`
	MaxFrameSize            int    `json:"max_frame_size"`
	IdleTimeoutMS           int64  `json:"idle_timeout_ms"`
	ResumeToken             string `json:"resume_token,omitempty"`
	PacketDownloadTimeoutMS int64  `json:"packet_download_timeout_ms,omitempty"`
	ResumeGraceMS           int64  `json:"resume_grace_ms,omitempty"`
}

type RSTPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type closeRequest struct {
	Reason string `json:"reason,omitempty"`
}

func NewServer(cfg ServerConfig) (*Server, error) {
	base := strings.TrimSpace(cfg.TunnelPath)
	if base == "" {
		return nil, fmt.Errorf("tunnel path is required")
	}
	base = "/" + strings.Trim(strings.TrimPrefix(base, "/"), "/")

	if cfg.MaxFrameSize <= 0 {
		cfg.MaxFrameSize = 64 * 1024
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
	if cfg.PacketDownloadTimeout <= 0 {
		cfg.PacketDownloadTimeout = 10 * time.Second
	}
	if cfg.ResumeBufferSize <= 0 {
		cfg.ResumeBufferSize = defaultResumeBufferSize(cfg.MaxSessions, cfg.MaxFrameSize)
	}
	if cfg.ResumeGracePeriod <= 0 {
		cfg.ResumeGracePeriod = 60 * time.Second
	}
	if strings.TrimSpace(cfg.Mode) == "" {
		cfg.Mode = "auto"
	}

	allowSet := make(map[string]struct{}, len(cfg.AllowTargets))
	for _, t := range cfg.AllowTargets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		allowSet[t] = struct{}{}
	}
	if len(allowSet) == 0 {
		return nil, fmt.Errorf("allow targets must not be empty")
	}

	dialer := cfg.Dialer
	if dialer == nil {
		dialer = &net.Dialer{Timeout: cfg.DialTimeout}
	}

	return &Server{
		cfg:            cfg,
		basePath:       base,
		allowTargetSet: allowSet,
		sessions:       NewSessionManager(cfg.MaxSessions, cfg.SessionIdleTimeout),
		dialer:         dialer,
		openReq:        make(map[string]*openRequestEntry),
	}, nil
}

func (s *Server) Close() {
	s.sessions.Close()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		log.WithFields(log.Fields{"remote": r.RemoteAddr, "method": r.Method, "path": r.URL.Path}).Warn("httptun server unauthorized request")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	path := r.URL.Path
	openPath := s.basePath + "/v1/open"
	if r.Method == http.MethodPost && (path == openPath || path == s.basePath+"/v2/open") {
		s.handleOpen(w, r)
		return
	}
	if r.Method == http.MethodPost && strings.HasPrefix(path, s.basePath+"/v2/upload/") {
		s.handleUploadV2(w, r, strings.TrimPrefix(path, s.basePath+"/v2/upload/"))
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(path, s.basePath+"/v2/download/") {
		s.handleDownloadV2(w, r, strings.TrimPrefix(path, s.basePath+"/v2/download/"))
		return
	}
	if r.Method == http.MethodPost && strings.HasPrefix(path, s.basePath+"/v2/ack/") {
		s.handleAckV2(w, r, strings.TrimPrefix(path, s.basePath+"/v2/ack/"))
		return
	}
	if r.Method == http.MethodPost && strings.HasPrefix(path, s.basePath+"/v2/resume/") {
		s.handleResumeV2(w, r, strings.TrimPrefix(path, s.basePath+"/v2/resume/"))
		return
	}

	uploadPrefix := s.basePath + "/v1/upload/"
	if r.Method == http.MethodPost && strings.HasPrefix(path, uploadPrefix) {
		s.handleUpload(w, r, strings.TrimPrefix(path, uploadPrefix))
		return
	}

	downloadPrefix := s.basePath + "/v1/download/"
	if r.Method == http.MethodGet && strings.HasPrefix(path, downloadPrefix) {
		s.handleDownload(w, r, strings.TrimPrefix(path, downloadPrefix))
		return
	}

	closePrefix := s.basePath + "/v1/close/"
	if r.Method == http.MethodPost && strings.HasPrefix(path, closePrefix) {
		s.handleClose(w, r, strings.TrimPrefix(path, closePrefix))
		return
	}

	http.Error(w, "not found", http.StatusNotFound)
}

func (s *Server) authorized(r *http.Request) bool {
	token := strings.TrimSpace(s.cfg.AuthToken)
	if token == "" {
		return true
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" {
		return false
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		return false
	}
	return strings.TrimSpace(strings.TrimPrefix(auth, prefix)) == token
}

func (s *Server) authSubject(r *http.Request) string {
	return strings.TrimSpace(r.Header.Get("Authorization"))
}

func (s *Server) handleOpen(w http.ResponseWriter, r *http.Request) {
	var req OpenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		log.WithFields(log.Fields{"remote": r.RemoteAddr}).WithError(err).Warn("httptun server decode open request failed")
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.Version == 0 {
		req.Version = 1
	}
	if req.Version != 1 && req.Version != 2 {
		http.Error(w, "unsupported version", http.StatusBadRequest)
		return
	}

	req.Target = strings.TrimSpace(req.Target)
	if req.Target == "" {
		log.WithField("remote", r.RemoteAddr).Warn("httptun server open request missing target")
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, ok := s.allowTargetSet[req.Target]; !ok {
		log.WithFields(log.Fields{"remote": r.RemoteAddr, "target": req.Target}).Warn("httptun server target not allowed")
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	openKey := strings.TrimSpace(req.ClientID)
	if openKey != "" {
		cached, inFlight, cachedResp := s.startOpenRequest(openKey)
		if inFlight {
			http.Error(w, "request in-flight", http.StatusConflict)
			return
		}
		if cached {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(cachedResp)
			return
		}
		defer func() {
			if rec := recover(); rec != nil {
				s.clearOpenRequest(openKey)
				panic(rec)
			}
		}()
	}

	conn, err := s.dialer.DialContext(r.Context(), "tcp", req.Target)
	if err != nil {
		if openKey != "" {
			s.clearOpenRequest(openKey)
		}
		log.WithFields(log.Fields{"remote": r.RemoteAddr, "target": req.Target}).WithError(err).Warn("httptun server dial target failed")
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}

	session, err := s.sessions.Create(req.Target)
	if err != nil {
		if openKey != "" {
			s.clearOpenRequest(openKey)
		}
		_ = conn.Close()
		log.WithFields(log.Fields{"remote": r.RemoteAddr, "target": req.Target, "max_sessions": s.cfg.MaxSessions}).WithError(err).Warn("httptun server create session failed")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	session.BindConn(conn)
	resumeToken := ""
	if req.Version == 2 {
		session.ConfigureV2(s.cfg.ResumeBufferSize)
		resumeToken, err = session.InitializeResume(s.authSubject(r), s.cfg.ResumeGracePeriod)
		if err != nil {
			session.Close("token_failed", time.Now())
			s.sessions.Delete(session.ID)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	log.WithFields(log.Fields{"session_id": session.ID, "target": req.Target, "remote": r.RemoteAddr}).Debug("httptun server session opened")

	resp := OpenResponse{
		Version:                 req.Version,
		SessionID:               session.ID,
		Mode:                    s.pickMode(req.Mode, r),
		MaxFrameSize:            s.cfg.MaxFrameSize,
		IdleTimeoutMS:           s.cfg.SessionIdleTimeout.Milliseconds(),
		ResumeToken:             resumeToken,
		PacketDownloadTimeoutMS: s.cfg.PacketDownloadTimeout.Milliseconds(),
		ResumeGraceMS:           s.cfg.ResumeGracePeriod.Milliseconds(),
	}
	if openKey != "" {
		s.completeOpenRequest(openKey, resp)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) startOpenRequest(key string) (cached bool, inFlight bool, resp OpenResponse) {
	s.openReqMu.Lock()
	defer s.openReqMu.Unlock()
	if entry, ok := s.openReq[key]; ok {
		if entry.inFlight {
			return false, true, OpenResponse{}
		}
		return true, false, entry.resp
	}
	s.openReq[key] = &openRequestEntry{inFlight: true}
	s.openReqOrder = append(s.openReqOrder, key)
	s.trimOpenRequestCacheLocked()
	return false, false, OpenResponse{}
}

func (s *Server) completeOpenRequest(key string, resp OpenResponse) {
	s.openReqMu.Lock()
	defer s.openReqMu.Unlock()
	entry, ok := s.openReq[key]
	if !ok {
		entry = &openRequestEntry{}
		s.openReq[key] = entry
		s.openReqOrder = append(s.openReqOrder, key)
	}
	entry.inFlight = false
	entry.resp = resp
	s.trimOpenRequestCacheLocked()
}

func (s *Server) clearOpenRequest(key string) {
	s.openReqMu.Lock()
	defer s.openReqMu.Unlock()
	entry, ok := s.openReq[key]
	if !ok || !entry.inFlight {
		return
	}
	delete(s.openReq, key)
	for i := range s.openReqOrder {
		if s.openReqOrder[i] == key {
			s.openReqOrder = append(s.openReqOrder[:i], s.openReqOrder[i+1:]...)
			break
		}
	}
}

func (s *Server) trimOpenRequestCacheLocked() {
	for len(s.openReqOrder) > maxTrackedOpenRequestIDs {
		evictIdx := -1
		for i, key := range s.openReqOrder {
			entry, ok := s.openReq[key]
			if !ok {
				evictIdx = i
				break
			}
			if entry.inFlight {
				continue
			}
			evictIdx = i
			break
		}
		if evictIdx < 0 {
			break
		}
		evictKey := s.openReqOrder[evictIdx]
		s.openReqOrder = append(s.openReqOrder[:evictIdx], s.openReqOrder[evictIdx+1:]...)
		delete(s.openReq, evictKey)
	}
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request, sid string) {
	session, ok := s.lookupSession(sid)
	if !ok {
		log.WithFields(log.Fields{"session_id": sid, "remote": r.RemoteAddr}).Warn("httptun server upload session not found")
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	conn := session.Conn()
	if conn == nil {
		log.WithFields(log.Fields{"session_id": sid, "remote": r.RemoteAddr}).Warn("httptun server upload session missing backend conn")
		http.Error(w, "conflict", http.StatusConflict)
		return
	}
	marker := ""
	if reqID := strings.TrimSpace(r.URL.Query().Get("req_id")); reqID != "" {
		marker = "upload:" + reqID
		if cached, statusCode, body, inFlight := session.StartPacketRequest(marker); inFlight {
			log.WithFields(log.Fields{"session_id": sid, "req_id": reqID, "remote": r.RemoteAddr}).Warn("httptun server packet upload request already in-flight")
			http.Error(w, "request in-flight", http.StatusConflict)
			return
		} else if cached {
			if statusCode == 0 {
				statusCode = http.StatusOK
			}
			w.WriteHeader(statusCode)
			if len(body) > 0 {
				_, _ = w.Write(body)
			}
			return
		}
		defer func() {
			if rec := recover(); rec != nil {
				session.ClearInFlightPacketRequest(marker)
				panic(rec)
			}
		}()
	}

	respondErr := func(statusCode int, msg string) {
		if marker != "" {
			session.ClearInFlightPacketRequest(marker)
		}
		http.Error(w, msg, statusCode)
	}

	log.WithFields(log.Fields{"session_id": sid, "remote": r.RemoteAddr}).Debug("httptun server upload stream opened")
	seenDataFrame := false

	for {
		frame, err := ReadFrame(r.Body, s.cfg.MaxFrameSize)
		if err != nil {
			if err == io.EOF {
				if !seenDataFrame {
					log.WithField("session_id", sid).Warn("httptun server upload closed before first data frame")
				}
				log.WithField("session_id", sid).Debug("httptun server upload stream eof")
				if marker != "" {
					session.CompletePacketRequest(marker, http.StatusOK, nil)
				}
				s.abortStreamUpload(session, marker, "upload_eof_without_fin")
				w.WriteHeader(http.StatusOK)
				return
			}
			log.WithField("session_id", sid).WithError(err).Warn("httptun server read upload frame failed")
			s.abortStreamUpload(session, marker, "upload_read_error")
			respondErr(http.StatusBadRequest, "bad request")
			return
		}

		now := time.Now()
		session.Touch(now)

		switch frame.Type {
		case FrameData:
			if !seenDataFrame {
				seenDataFrame = true
				log.WithFields(log.Fields{"session_id": sid, "payload_bytes": len(frame.Payload)}).Debug("httptun server received first upload data frame")
			}
			if _, err := conn.Write(frame.Payload); err != nil {
				log.WithField("session_id", sid).WithError(err).Warn("httptun server forward upload payload failed")
				s.abortStreamUpload(session, marker, "upload_backend_error")
				respondErr(http.StatusBadGateway, "bad gateway")
				return
			}
		case FramePing:
			continue
		case FrameFIN:
			if tcpConn, ok := conn.(*net.TCPConn); ok {
				_ = tcpConn.CloseWrite()
			}
			session.CloseUpload(now)
			s.gcClosedSession(session)
			if marker != "" {
				session.CompletePacketRequest(marker, http.StatusOK, nil)
			}
			log.WithField("session_id", sid).Debug("httptun server upload closed by FIN")
			w.WriteHeader(http.StatusOK)
			return
		case FrameRST:
			session.Close("upload_rst", now)
			s.sessions.Delete(session.ID)
			if marker != "" {
				session.CompletePacketRequest(marker, http.StatusOK, nil)
			}
			log.WithField("session_id", sid).Warn("httptun server upload reset by client")
			w.WriteHeader(http.StatusOK)
			return
		default:
			log.WithFields(log.Fields{"session_id": sid, "frame_type": frame.Type}).Warn("httptun server upload got unsupported frame")
			s.abortStreamUpload(session, marker, "upload_bad_frame")
			respondErr(http.StatusBadRequest, "bad request")
			return
		}
	}
}

func (s *Server) abortStreamUpload(session *Session, marker, reason string) {
	if marker != "" {
		return
	}
	session.Close(reason, time.Now())
	s.sessions.Delete(session.ID)
	log.WithFields(log.Fields{"session_id": session.ID, "reason": reason}).Warn("httptun server stream upload aborted")
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request, sid string) {
	session, ok := s.lookupSession(sid)
	if !ok {
		log.WithFields(log.Fields{"session_id": sid, "remote": r.RemoteAddr}).Warn("httptun server download session not found")
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	conn := session.Conn()
	if conn == nil {
		log.WithFields(log.Fields{"session_id": sid, "remote": r.RemoteAddr}).Warn("httptun server download session missing backend conn")
		http.Error(w, "conflict", http.StatusConflict)
		return
	}

	packetMode := strings.TrimSpace(r.URL.Query().Get("packet")) == "1"
	if packetMode {
		if reqID := strings.TrimSpace(r.URL.Query().Get("req_id")); reqID != "" {
			marker := "download:" + reqID
			if cached, statusCode, body, inFlight := session.StartPacketRequest(marker); inFlight {
				log.WithFields(log.Fields{"session_id": sid, "req_id": reqID, "remote": r.RemoteAddr}).Warn("httptun server packet download request already in-flight")
				http.Error(w, "request in-flight", http.StatusConflict)
				return
			} else if cached {
				if statusCode == 0 {
					statusCode = http.StatusOK
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(statusCode)
				if len(body) > 0 {
					_, _ = w.Write(body)
				}
				return
			}

			var cache bytes.Buffer
			complete := func() {
				session.CompletePacketRequest(marker, http.StatusOK, cache.Bytes())
			}
			clear := func() {
				session.ClearInFlightPacketRequest(marker)
			}

			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)

			flusher, _ := w.(http.Flusher)
			buf := make([]byte, s.cfg.MaxFrameSize)
			packetDeadline := time.Now().Add(s.cfg.PacketDownloadTimeout)
			session.TouchFuture(packetDeadline)
			_ = conn.SetReadDeadline(packetDeadline)

			for {
				n, err := conn.Read(buf)
				now := time.Now()
				session.Touch(now)

				if n > 0 {
					payload := append([]byte(nil), buf[:n]...)
					if err := WriteFrame(&cache, FrameData, payload, s.cfg.MaxFrameSize); err != nil {
						clear()
						return
					}
					if err := WriteFrame(w, FrameData, payload, s.cfg.MaxFrameSize); err != nil {
						complete()
						return
					}
					if flusher != nil {
						flusher.Flush()
					}
				}

				if err != nil {
					if err == io.EOF {
						if err := WriteFrame(&cache, FrameFIN, nil, s.cfg.MaxFrameSize); err != nil {
							clear()
							return
						}
						if err := WriteFrame(w, FrameFIN, nil, s.cfg.MaxFrameSize); err != nil {
							complete()
							return
						}
						if flusher != nil {
							flusher.Flush()
						}
						session.CloseDownload(now)
						s.gcClosedSession(session)
						complete()
						log.WithField("session_id", sid).Debug("httptun server backend connection closed (EOF)")
						return
					}

					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						log.WithField("session_id", sid).Debug("httptun server packet-mode download timeout")
						complete()
						return
					}

					session.Close("download_read_failed", now)
					s.sessions.Delete(session.ID)
					clear()
					log.WithField("session_id", sid).WithError(err).Warn("httptun server read backend payload failed")
					return
				}
			}
		}
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	buf := make([]byte, s.cfg.MaxFrameSize)
	if packetMode {
		packetDeadline := time.Now().Add(s.cfg.PacketDownloadTimeout)
		session.TouchFuture(packetDeadline)
		_ = conn.SetReadDeadline(packetDeadline)
	}

	for {
		if !packetMode && s.cfg.SessionIdleTimeout > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(s.cfg.SessionIdleTimeout))
		}

		n, err := conn.Read(buf)
		now := time.Now()
		session.Touch(now)

		if n > 0 {
			if err := WriteFrame(w, FrameData, buf[:n], s.cfg.MaxFrameSize); err != nil {
				session.Close("download_write_failed", now)
				s.sessions.Delete(session.ID)
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}

		if err != nil {
			if err == io.EOF {
				_ = WriteFrame(w, FrameFIN, nil, s.cfg.MaxFrameSize)
				if flusher != nil {
					flusher.Flush()
				}
				session.CloseDownload(now)
				s.gcClosedSession(session)
				log.WithField("session_id", sid).Debug("httptun server backend connection closed (EOF)")
				return
			}

			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if packetMode {
					log.WithField("session_id", sid).Debug("httptun server packet-mode download timeout")
					return
				}
				if session.IsExpired(now, s.cfg.SessionIdleTimeout) {
					session.Expire("idle_timeout", now)
					s.sessions.Delete(session.ID)
					log.WithField("session_id", sid).Warn("httptun server session expired during download")
					return
				}
				continue
			}

			session.Close("download_read_failed", now)
			s.sessions.Delete(session.ID)
			log.WithField("session_id", sid).WithError(err).Warn("httptun server read backend payload failed")
			return
		}
	}
}

func (s *Server) handleClose(w http.ResponseWriter, r *http.Request, sid string) {
	session, ok := s.lookupSession(sid)
	if !ok {
		log.WithFields(log.Fields{"session_id": sid, "remote": r.RemoteAddr}).Debug("httptun server close session not found")
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	var req closeRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "client_closed"
	}
	session.Close(reason, time.Now())
	s.sessions.Delete(session.ID)
	log.WithFields(log.Fields{"session_id": sid, "reason": reason, "remote": r.RemoteAddr}).Info("httptun server session closed")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) lookupSession(sid string) (*Session, bool) {
	sid = strings.TrimSpace(sid)
	if sid == "" {
		return nil, false
	}
	session, ok := s.sessions.Get(sid)
	if !ok {
		return nil, false
	}
	now := time.Now()
	if state := session.State(); state == SessionExpired || (state == SessionClosed && !session.HasDownloadTombstone(now)) {
		s.sessions.Delete(sid)
		return nil, false
	}
	if reason := session.ExpirationReason(now, s.cfg.SessionIdleTimeout); reason != "" {
		session.Expire(reason, now)
		s.sessions.Delete(sid)
		return nil, false
	}
	return session, true
}

func (s *Server) gcClosedSession(session *Session) {
	state := session.State()
	if state == SessionClosed && session.HasDownloadTombstone(time.Now()) {
		return
	}
	if state == SessionClosed || state == SessionExpired {
		s.sessions.Delete(session.ID)
	}
}

func NewHTTPServer(addr string, cfg ServerConfig) (*http.Server, *Server, error) {
	h, err := NewServer(cfg)
	if err != nil {
		return nil, nil, err
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Addr:      addr,
		Handler:   h,
		Protocols: protocols,
	}
	return srv, h, nil
}

func (s *Server) pickMode(reqMode string, r *http.Request) string {
	selected := pickMode(reqMode, s.cfg.Mode)
	if selected == "packet" || selected == "stream" {
		if selected == "packet" || !shouldPreferPacketForRequest(r) {
			return selected
		}
	}
	if shouldPreferPacketForRequest(r) {
		log.WithFields(log.Fields{
			"remote": r.RemoteAddr,
			"path":   r.URL.Path,
		}).Debug("httptun server auto mode selected packet for proxy/CDN request")
		return "packet"
	}
	return selected
}

func pickMode(reqMode, serverMode string) string {
	reqMode = strings.ToLower(strings.TrimSpace(reqMode))
	serverMode = strings.ToLower(strings.TrimSpace(serverMode))
	if serverMode == "stream" || serverMode == "packet" {
		return serverMode
	}
	if reqMode == "stream" || reqMode == "packet" {
		return reqMode
	}
	return "stream"
}

func shouldPreferPacketForRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	headers := []string{"CF-Ray", "CF-Connecting-IP", "CDN-Loop", "X-CDN-Loop", "X-Forwarded-For"}
	for _, key := range headers {
		if strings.TrimSpace(r.Header.Get(key)) != "" {
			return true
		}
	}
	via := strings.ToLower(strings.TrimSpace(r.Header.Get("Via")))
	if via != "" && (strings.Contains(via, "cloudflare") || strings.Contains(via, "cdn") || strings.Contains(via, "proxy")) {
		return true
	}
	xfp := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
	if xfp == "https" {
		return true
	}
	xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
	if xff != "" && !strings.HasPrefix(strings.TrimSpace(r.RemoteAddr), "127.0.0.1:") {
		return true
	}
	return false
}

func StartHTTPServer(ctx context.Context, srv *http.Server) error {
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}
