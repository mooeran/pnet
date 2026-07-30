package httptun

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	headerAck        = "X-HTTPTun-Ack"
	headerNextOffset = "X-HTTPTun-Next-Offset"
	headerFIN        = "X-HTTPTun-FIN"
)

func queryOffset(r *http.Request) (int64, error) {
	return strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
}

func (s *Server) handleUploadV2(w http.ResponseWriter, r *http.Request, sid string) {
	session, ok := s.lookupSession(sid)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	offset, err := queryOffset(r)
	if err != nil || offset < 0 {
		http.Error(w, "invalid offset", http.StatusBadRequest)
		return
	}
	payload, err := io.ReadAll(io.LimitReader(r.Body, int64(s.cfg.ResumeBufferSize)+1))
	if err != nil {
		session.Detach(time.Now())
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	if len(payload) > s.cfg.ResumeBufferSize {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	fin := r.Header.Get(headerFIN) == "1"
	var ack int64
	var exact bool
	if fin {
		ack, exact, err = session.WriteUploadFIN(offset, payload, time.Now())
	} else {
		ack, exact, err = session.WriteUpload(offset, payload)
	}
	w.Header().Set(headerAck, strconv.FormatInt(ack, 10))
	if err != nil {
		if errors.Is(err, ErrUploadClosed) {
			http.Error(w, "upload closed", http.StatusConflict)
			return
		}
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	if !exact && offset > ack {
		http.Error(w, "offset gap", http.StatusConflict)
		return
	}
	if fin && exact {
		if tcp, ok := session.Conn().(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		s.gcClosedSession(session)
	}
	session.ConfirmAttached(time.Now())
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleDownloadV2(w http.ResponseWriter, r *http.Request, sid string) {
	session, ok := s.lookupSession(sid)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	offset, err := queryOffset(r)
	if err != nil || offset < 0 {
		http.Error(w, "invalid offset", http.StatusBadRequest)
		return
	}
	session.v2ReadMu.Lock()
	defer session.v2ReadMu.Unlock()
	data, end, eof, err := session.DownloadSnapshot(offset)
	if err != nil {
		w.Header().Set(headerNextOffset, strconv.FormatInt(end, 10))
		http.Error(w, "offset out of range", http.StatusConflict)
		return
	}
	if len(data) == 0 && !eof && r.URL.Query().Get("wait") == "1" {
		available := session.DownloadBufferAvailable()
		if available > 0 {
			conn := session.Conn()
			deadline := time.Now().Add(s.cfg.PacketDownloadTimeout)
			session.TouchFuture(deadline)
			_ = conn.SetReadDeadline(deadline)
			buf := make([]byte, min(s.cfg.MaxFrameSize, available))
			n, readErr := conn.Read(buf)
			_ = conn.SetReadDeadline(time.Time{})
			if n > 0 && !session.AppendDownload(buf[:n]) {
				log.WithFields(log.Fields{"session_id": sid, "offset": offset, "read_bytes": n, "buffer_available": available}).Warn("httptun server v2 download resume buffer full")
				http.Error(w, "resume buffer full", http.StatusInsufficientStorage)
				return
			}
			if readErr == io.EOF {
				session.MarkDownloadEOF(time.Now())
				session.CloseDownload(time.Now())
				s.gcClosedSession(session)
				log.WithFields(log.Fields{"session_id": sid, "offset": offset, "read_bytes": n}).Debug("httptun server v2 backend reached EOF")
			}
			if readErr != nil {
				if ne, ok := readErr.(net.Error); !ok || !ne.Timeout() {
					if readErr != io.EOF {
						log.WithFields(log.Fields{"session_id": sid, "offset": offset, "read_bytes": n}).WithError(readErr).Warn("httptun server v2 backend read failed")
						http.Error(w, "bad gateway", http.StatusBadGateway)
						return
					}
				}
			}
		}
		data, end, eof, err = session.DownloadSnapshot(offset)
		if err != nil {
			http.Error(w, "offset out of range", http.StatusConflict)
			return
		}
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(headerNextOffset, strconv.FormatInt(end, 10))
	if eof {
		w.Header().Set(headerFIN, "1")
	}
	session.ConfirmAttached(time.Now())
	if _, err := w.Write(data); err != nil {
		session.Detach(time.Now())
		log.WithFields(log.Fields{
			"session_id": sid,
			"offset":     offset,
			"end_offset": end,
			"body_bytes": len(data),
			"fin":        eof,
		}).WithError(err).Warn("httptun server v2 download response write failed")
	}
}

func (s *Server) handleAckV2(w http.ResponseWriter, r *http.Request, sid string) {
	session, ok := s.lookupSession(sid)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	var req struct {
		DownloadOffset int64 `json:"download_offset"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.DownloadOffset < 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := session.AckDownload(req.DownloadOffset); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	session.ConfirmAttached(time.Now())
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleResumeV2(w http.ResponseWriter, r *http.Request, sid string) {
	session, ok := s.lookupSession(sid)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	var req struct {
		ResumeToken         string `json:"resume_token"`
		RequestID           string `json:"req_id"`
		UploadAckedOffset   int64  `json:"upload_acked_offset"`
		DownloadAckedOffset int64  `json:"download_acked_offset"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ResumeToken == "" || req.RequestID == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	newToken, err := session.Resume(req.ResumeToken, req.RequestID, s.authSubject(r), req.UploadAckedOffset, req.DownloadAckedOffset, time.Now())
	if err != nil {
		if session.State() == SessionExpired {
			s.sessions.Delete(session.ID)
		}
		http.Error(w, "resume rejected", http.StatusConflict)
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		ResumeToken       string `json:"resume_token"`
		UploadAckedOffset int64  `json:"upload_acked_offset"`
	}{newToken, session.UploadOffset()})
}
