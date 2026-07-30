package httptun

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

var ErrUploadClosed = errors.New("upload already closed")

type SessionState string

const (
	SessionOpening            SessionState = "opening"
	SessionActive             SessionState = "active"
	SessionHalfClosedUpload   SessionState = "half_closed_upload"
	SessionHalfClosedDownload SessionState = "half_closed_download"
	SessionClosed             SessionState = "closed"
	SessionExpired            SessionState = "expired"
	SessionDetached           SessionState = "detached"
	SessionResuming           SessionState = "resuming"
)

var (
	maxTrackedPacketRequestIDs    = 2048
	maxTrackedPacketResponseBytes = 16 * 1024 * 1024
	packetRequestCacheTTL         = 30 * time.Second
	sessionPressureIdle           = 30 * time.Second
)

type packetRequestEntry struct {
	inFlight   bool
	statusCode int
	body       []byte
	completed  time.Time
}

type Session struct {
	ID        string
	Target    string
	CreatedAt time.Time

	mu                     sync.RWMutex
	lastActive             time.Time
	state                  SessionState
	uploadClosed           bool
	downloadClosed         bool
	closedReason           string
	conn                   net.Conn
	connCloseOnce          sync.Once
	packetReqSeen          map[string]*packetRequestEntry
	packetReqOrder         []string
	packetRespSize         int
	version                int
	uploadOffset           int64
	downloadBase           int64
	downloadData           []byte
	downloadEOF            bool
	downloadTombstoneUntil time.Time
	resumeLimit            int
	v2ReadMu               sync.Mutex
	v2UploadMu             sync.Mutex
	resumeMu               sync.Mutex
	resumeHash             [32]byte
	resumeKey              [32]byte
	resumeReplayHash       [32]byte
	resumeReplayReqID      string
	resumeSubject          [32]byte
	resumeGrace            time.Duration
	detachedAt             time.Time
}

func newResumeToken() (string, [32]byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	return token, sha256.Sum256([]byte(token)), nil
}

func (s *Session) InitializeResume(subject string, grace time.Duration) (string, error) {
	token, hash, err := newResumeToken()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resumeHash = hash
	if _, err := rand.Read(s.resumeKey[:]); err != nil {
		return "", err
	}
	s.resumeSubject = sha256.Sum256([]byte(subject))
	s.resumeGrace = grace
	return token, nil
}

func (s *Session) derivedResumeToken(tokenHash [32]byte, reqID string) (string, [32]byte) {
	mac := hmac.New(sha256.New, s.resumeKey[:])
	_, _ = mac.Write(tokenHash[:])
	_, _ = mac.Write([]byte(reqID))
	token := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return token, sha256.Sum256([]byte(token))
}

func (s *Session) Detach(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == SessionClosed || s.state == SessionExpired {
		return
	}
	if s.detachedAt.IsZero() {
		s.detachedAt = now
	}
	s.state = SessionDetached
}

func (s *Session) Resume(token, reqID, subject string, uploadAcked, downloadAcked int64, now time.Time) (string, error) {
	s.resumeMu.Lock()
	defer s.resumeMu.Unlock()
	s.mu.Lock()
	if s.state == SessionClosed || s.state == SessionExpired {
		s.mu.Unlock()
		return "", fmt.Errorf("session closed")
	}
	previousState, previousDetachedAt := s.state, s.detachedAt
	if s.detachedAt.IsZero() {
		s.detachedAt = now
	}
	s.state = SessionDetached
	wantToken := sha256.Sum256([]byte(token))
	wantSubject := sha256.Sum256([]byte(subject))
	currentToken := subtle.ConstantTimeCompare(wantToken[:], s.resumeHash[:]) == 1
	replayedToken := reqID != "" && reqID == s.resumeReplayReqID && subtle.ConstantTimeCompare(wantToken[:], s.resumeReplayHash[:]) == 1
	if (!currentToken && !replayedToken) || subtle.ConstantTimeCompare(wantSubject[:], s.resumeSubject[:]) != 1 {
		s.state, s.detachedAt = previousState, previousDetachedAt
		s.mu.Unlock()
		return "", fmt.Errorf("invalid resume token")
	}
	if s.resumeGrace > 0 && now.Sub(s.detachedAt) > s.resumeGrace {
		s.state = SessionExpired
		s.closedReason = "resume_grace_timeout"
		s.closeConnLocked()
		s.mu.Unlock()
		return "", fmt.Errorf("resume expired")
	}
	end := s.downloadBase + int64(len(s.downloadData))
	if uploadAcked < 0 || uploadAcked > s.uploadOffset || downloadAcked < s.downloadBase || downloadAcked > end {
		s.state, s.detachedAt = previousState, previousDetachedAt
		s.mu.Unlock()
		return "", fmt.Errorf("invalid resume offsets")
	}
	s.state = SessionResuming
	drop := int(downloadAcked - s.downloadBase)
	s.downloadData = append(s.downloadData[:0], s.downloadData[drop:]...)
	s.downloadBase = downloadAcked
	s.mu.Unlock()
	newToken, hash := s.derivedResumeToken(wantToken, reqID)
	s.mu.Lock()
	if currentToken {
		s.resumeReplayHash = wantToken
		s.resumeReplayReqID = reqID
	}
	s.resumeHash = hash
	s.state = SessionActive
	s.refreshStateLocked()
	s.lastActive = now
	s.detachedAt = time.Time{}
	s.mu.Unlock()
	return newToken, nil
}

func (s *Session) ConfirmAttached(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.detachedAt = time.Time{}
	if s.state == SessionDetached || s.state == SessionResuming {
		s.state = SessionActive
	}
	s.refreshStateLocked()
	if now.After(s.lastActive) {
		s.lastActive = now
	}
}

func (s *Session) DownloadBufferAvailable() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	available := s.resumeLimit - len(s.downloadData)
	if available < 0 {
		return 0
	}
	return available
}

func NewSession(id, target string, now time.Time) *Session {
	return &Session{
		ID:            id,
		Target:        target,
		CreatedAt:     now,
		lastActive:    now,
		state:         SessionOpening,
		packetReqSeen: make(map[string]*packetRequestEntry),
	}
}

func (s *Session) ConfigureV2(limit int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.version = 2
	if limit <= 0 {
		limit = defaultServerResumeBufferSize
	}
	s.resumeLimit = limit
}

func (s *Session) UploadOffset() int64 { s.mu.RLock(); defer s.mu.RUnlock(); return s.uploadOffset }

func (s *Session) WriteUpload(offset int64, payload []byte) (int64, bool, error) {
	s.v2UploadMu.Lock()
	defer s.v2UploadMu.Unlock()
	return s.writeUploadLocked(offset, payload)
}

func (s *Session) WriteUploadFIN(offset int64, payload []byte, now time.Time) (int64, bool, error) {
	s.v2UploadMu.Lock()
	defer s.v2UploadMu.Unlock()
	s.mu.RLock()
	expected, closed := s.uploadOffset, s.uploadClosed
	s.mu.RUnlock()
	if closed {
		if offset <= expected && offset+int64(len(payload)) == expected {
			return expected, true, nil
		}
		return expected, false, ErrUploadClosed
	}
	ack, exact, err := s.writeUploadLocked(offset, payload)
	if err != nil || !exact {
		return ack, exact, err
	}
	s.mu.Lock()
	s.uploadClosed = true
	s.lastActive = now
	s.refreshStateLocked()
	s.mu.Unlock()
	return ack, true, nil
}

func (s *Session) writeUploadLocked(offset int64, payload []byte) (int64, bool, error) {
	s.mu.RLock()
	expected := s.uploadOffset
	conn := s.conn
	uploadClosed := s.uploadClosed
	s.mu.RUnlock()
	if uploadClosed {
		return expected, false, ErrUploadClosed
	}
	if offset != expected {
		return expected, false, nil
	}
	for len(payload) > 0 {
		n, err := conn.Write(payload)
		if n > 0 {
			s.mu.Lock()
			s.uploadOffset += int64(n)
			expected = s.uploadOffset
			s.lastActive = time.Now()
			s.mu.Unlock()
			payload = payload[n:]
		}
		if err != nil {
			return expected, true, err
		}
		if n == 0 {
			return expected, true, io.ErrNoProgress
		}
	}
	return expected, true, nil
}

func (s *Session) DownloadSnapshot(offset int64) ([]byte, int64, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	end := s.downloadBase + int64(len(s.downloadData))
	if offset < s.downloadBase || offset > end {
		return nil, end, false, fmt.Errorf("download offset out of range")
	}
	return append([]byte(nil), s.downloadData[offset-s.downloadBase:]...), end, s.downloadEOF, nil
}

func (s *Session) AppendDownload(payload []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.downloadData)+len(payload) > s.resumeLimit {
		return false
	}
	s.downloadData = append(s.downloadData, payload...)
	s.lastActive = time.Now()
	return true
}

func (s *Session) MarkDownloadEOF(now time.Time) {
	s.mu.Lock()
	s.downloadEOF = true
	if s.resumeGrace > 0 {
		s.downloadTombstoneUntil = now.Add(s.resumeGrace)
	}
	s.mu.Unlock()
}

func (s *Session) HasDownloadTombstone(now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.downloadEOF && !s.downloadTombstoneUntil.IsZero() && now.Before(s.downloadTombstoneUntil)
}

func (s *Session) TombstoneDeadline() (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.downloadTombstoneUntil, s.state == SessionClosed && !s.downloadTombstoneUntil.IsZero()
}

func (s *Session) AckDownload(offset int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	end := s.downloadBase + int64(len(s.downloadData))
	if offset < 0 {
		return fmt.Errorf("download ack out of range")
	}
	if offset <= s.downloadBase {
		return nil
	}
	if offset > end {
		return fmt.Errorf("download ack out of range")
	}
	drop := int(offset - s.downloadBase)
	s.downloadData = append(s.downloadData[:0], s.downloadData[drop:]...)
	s.downloadBase = offset
	s.lastActive = time.Now()
	return nil
}

func (s *Session) StartPacketRequest(marker string) (cached bool, statusCode int, body []byte, inFlight bool) {
	marker = strings.TrimSpace(marker)
	if marker == "" {
		return false, 0, nil, false
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.pruneExpiredLocked(now)
	if entry, exists := s.packetReqSeen[marker]; exists {
		if !entry.inFlight && s.isEntryExpiredLocked(entry, now) {
			s.removeEntryByMarkerLocked(marker)
		} else {
			if entry.inFlight {
				return false, 0, nil, true
			}
			respBody := append([]byte(nil), entry.body...)
			return true, entry.statusCode, respBody, false
		}
	}
	s.packetReqSeen[marker] = &packetRequestEntry{inFlight: true}
	s.packetReqOrder = append(s.packetReqOrder, marker)
	s.pruneOverflowLocked()
	return false, 0, nil, false
}

func (s *Session) CompletePacketRequest(marker string, statusCode int, body []byte) {
	marker = strings.TrimSpace(marker)
	if marker == "" {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	entry, exists := s.packetReqSeen[marker]
	if !exists {
		entry = &packetRequestEntry{}
		s.packetReqSeen[marker] = entry
		s.packetReqOrder = append(s.packetReqOrder, marker)
	}
	s.packetRespSize -= len(entry.body)
	if s.packetRespSize < 0 {
		s.packetRespSize = 0
	}
	entry.inFlight = false
	entry.statusCode = statusCode
	entry.completed = now
	entry.body = append(entry.body[:0], body...)
	s.packetRespSize += len(entry.body)

	s.pruneExpiredLocked(now)
	s.pruneOverflowLocked()
}

func (s *Session) ClearInFlightPacketRequest(marker string) {
	marker = strings.TrimSpace(marker)
	if marker == "" {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	entry, exists := s.packetReqSeen[marker]
	if !exists || !entry.inFlight {
		return
	}
	s.removeEntryByMarkerLocked(marker)
}

func (s *Session) isEntryExpiredLocked(entry *packetRequestEntry, now time.Time) bool {
	if entry == nil || entry.inFlight {
		return false
	}
	if packetRequestCacheTTL <= 0 || entry.completed.IsZero() {
		return false
	}
	return now.Sub(entry.completed) > packetRequestCacheTTL
}

func (s *Session) pruneExpiredLocked(now time.Time) {
	for i := 0; i < len(s.packetReqOrder); {
		marker := s.packetReqOrder[i]
		entry, ok := s.packetReqSeen[marker]
		if !ok {
			s.packetReqOrder = append(s.packetReqOrder[:i], s.packetReqOrder[i+1:]...)
			continue
		}
		if s.isEntryExpiredLocked(entry, now) {
			s.removeEntryAtLocked(i)
			continue
		}
		i++
	}
}

func (s *Session) pruneOverflowLocked() {
	for len(s.packetReqOrder) > maxTrackedPacketRequestIDs {
		idx := s.firstEvictableIndexLocked()
		if idx < 0 {
			break
		}
		s.removeEntryAtLocked(idx)
	}
	for maxTrackedPacketResponseBytes > 0 && s.packetRespSize > maxTrackedPacketResponseBytes {
		idx := s.firstEvictableIndexLocked()
		if idx < 0 {
			break
		}
		s.removeEntryAtLocked(idx)
	}
}

func (s *Session) firstEvictableIndexLocked() int {
	for i, marker := range s.packetReqOrder {
		entry, ok := s.packetReqSeen[marker]
		if !ok {
			return i
		}
		if entry.inFlight {
			continue
		}
		return i
	}
	return -1
}

func (s *Session) removeEntryByMarkerLocked(marker string) {
	for i, m := range s.packetReqOrder {
		if m == marker {
			s.removeEntryAtLocked(i)
			return
		}
	}
	if entry, ok := s.packetReqSeen[marker]; ok {
		s.packetRespSize -= len(entry.body)
		if s.packetRespSize < 0 {
			s.packetRespSize = 0
		}
		delete(s.packetReqSeen, marker)
	}
}

func (s *Session) removeEntryAtLocked(idx int) {
	if idx < 0 || idx >= len(s.packetReqOrder) {
		return
	}
	marker := s.packetReqOrder[idx]
	s.packetReqOrder = append(s.packetReqOrder[:idx], s.packetReqOrder[idx+1:]...)
	if entry, ok := s.packetReqSeen[marker]; ok {
		s.packetRespSize -= len(entry.body)
		if s.packetRespSize < 0 {
			s.packetRespSize = 0
		}
		delete(s.packetReqSeen, marker)
	}
}

func (s *Session) Activate(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == SessionOpening {
		s.state = SessionActive
	}
	s.lastActive = now
}

func (s *Session) Touch(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == SessionClosed || s.state == SessionExpired {
		return
	}
	if now.After(s.lastActive) {
		s.lastActive = now
	}
}

func (s *Session) TouchFuture(until time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == SessionClosed || s.state == SessionExpired {
		return
	}
	if until.After(s.lastActive) {
		s.lastActive = until
	}
}

func (s *Session) CloseUpload(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == SessionClosed || s.state == SessionExpired {
		return
	}
	s.uploadClosed = true
	s.lastActive = now
	s.refreshStateLocked()
}

func (s *Session) CloseDownload(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == SessionClosed || s.state == SessionExpired {
		return
	}
	s.downloadClosed = true
	s.lastActive = now
	s.refreshStateLocked()
}

func (s *Session) Close(reason string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uploadClosed = true
	s.downloadClosed = true
	s.closedReason = reason
	s.lastActive = now
	s.state = SessionClosed
	s.closeConnLocked()
}

func (s *Session) Expire(reason string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == SessionClosed {
		return
	}
	s.expireLocked(reason, now)
}

func (s *Session) expireLocked(reason string, now time.Time) {
	s.uploadClosed = true
	s.downloadClosed = true
	s.lastActive = now
	s.closedReason = reason
	s.state = SessionExpired
	s.closeConnLocked()
}

func (s *Session) BindConn(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conn = conn
}

func (s *Session) Conn() net.Conn {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.conn
}

func (s *Session) State() SessionState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state
}

func (s *Session) LastActive() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastActive
}

func (s *Session) reclaimableIdleSince(cutoff time.Time) (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.reclaimableIdleLocked(cutoff) {
		return time.Time{}, false
	}
	return s.lastActive, true
}

func (s *Session) reclaimableIdleLocked(cutoff time.Time) bool {
	if s.conn == nil || s.lastActive.After(cutoff) {
		return false
	}
	switch s.state {
	case SessionActive, SessionHalfClosedUpload, SessionHalfClosedDownload:
		return true
	default:
		return false
	}
}

func (s *Session) expireIfReclaimableIdle(cutoff, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.reclaimableIdleLocked(cutoff) {
		return false
	}
	s.expireLocked("pressure_reclaimed", now)
	return true
}

func (s *Session) ClosedReason() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.closedReason
}

func (s *Session) IsExpired(now time.Time, idleTimeout time.Duration) bool {
	return s.ExpirationReason(now, idleTimeout) != ""
}

func (s *Session) ExpirationReason(now time.Time, idleTimeout time.Duration) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state == SessionExpired {
		return ""
	}
	if s.state == SessionClosed {
		if !s.downloadTombstoneUntil.IsZero() && !now.Before(s.downloadTombstoneUntil) {
			return "terminal_tombstone_expired"
		}
		return ""
	}
	if !s.detachedAt.IsZero() && s.resumeGrace > 0 {
		if now.Sub(s.detachedAt) >= s.resumeGrace {
			return "resume_grace_timeout"
		}
		return ""
	}
	if idleTimeout <= 0 {
		return ""
	}
	if now.Sub(s.lastActive) >= idleTimeout {
		return "idle_timeout"
	}
	return ""
}

func (s *Session) refreshStateLocked() {
	if s.uploadClosed && s.downloadClosed {
		s.state = SessionClosed
		s.closeConnLocked()
		return
	}
	if s.uploadClosed {
		s.state = SessionHalfClosedUpload
		return
	}
	if s.downloadClosed {
		s.state = SessionHalfClosedDownload
		return
	}
	if s.state == SessionOpening {
		s.state = SessionActive
	}
}

func (s *Session) closeConnLocked() {
	if s.conn == nil {
		return
	}
	conn := s.conn
	s.connCloseOnce.Do(func() {
		_ = conn.Close()
	})
}

type SessionManager struct {
	mu          sync.RWMutex
	sessions    map[string]*Session
	maxSessions int
	idleTimeout time.Duration
	now         func() time.Time

	janitorStop chan struct{}
	janitorDone chan struct{}
}

func NewSessionManager(maxSessions int, idleTimeout time.Duration) *SessionManager {
	return NewSessionManagerWithClock(maxSessions, idleTimeout, time.Now)
}

func NewSessionManagerWithClock(maxSessions int, idleTimeout time.Duration, now func() time.Time) *SessionManager {
	if maxSessions <= 0 {
		maxSessions = 1024
	}
	if now == nil {
		now = time.Now
	}
	m := &SessionManager{
		sessions:    make(map[string]*Session),
		maxSessions: maxSessions,
		idleTimeout: idleTimeout,
		now:         now,
		janitorStop: make(chan struct{}),
		janitorDone: make(chan struct{}),
	}
	go m.janitor()
	return m
}

func (m *SessionManager) Create(target string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if len(m.sessions) >= m.maxSessions {
		var evictID string
		var earliest time.Time
		for id, session := range m.sessions {
			if deadline, ok := session.TombstoneDeadline(); ok && !deadline.After(now) && (earliest.IsZero() || deadline.Before(earliest)) {
				evictID, earliest = id, deadline
			}
		}
		if evictID == "" {
			cutoff := now.Add(-sessionPressureIdle)
			for id, session := range m.sessions {
				if lastActive, ok := session.reclaimableIdleSince(cutoff); ok && (earliest.IsZero() || lastActive.Before(earliest)) {
					evictID, earliest = id, lastActive
				}
			}
			if evictID != "" {
				if !m.sessions[evictID].expireIfReclaimableIdle(cutoff, now) {
					evictID = ""
				}
			}
		}
		if evictID == "" {
			return nil, fmt.Errorf("session limit exceeded")
		}
		delete(m.sessions, evictID)
	}
	id, err := newSessionID()
	if err != nil {
		return nil, err
	}
	s := NewSession(id, target, now)
	s.Activate(now)
	m.sessions[id] = s
	return s, nil
}

func (m *SessionManager) Get(id string) (*Session, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.sessions[id]
	return s, ok
}

func (m *SessionManager) Delete(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
}

func (m *SessionManager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sessions)
}

func (m *SessionManager) Close() {
	select {
	case <-m.janitorDone:
		return
	default:
	}
	close(m.janitorStop)
	<-m.janitorDone

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for id, s := range m.sessions {
		s.Close("manager_closed", now)
		delete(m.sessions, id)
	}
}

func (m *SessionManager) janitor() {
	interval := 5 * time.Second
	if m.idleTimeout > 0 && m.idleTimeout < interval {
		interval = m.idleTimeout
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	defer close(m.janitorDone)

	for {
		select {
		case <-m.janitorStop:
			return
		case <-ticker.C:
			m.collectExpired()
		}
	}
}

func (m *SessionManager) collectExpired() {
	now := m.now()

	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if reason := s.ExpirationReason(now, m.idleTimeout); reason != "" {
			s.Expire(reason, now)
			delete(m.sessions, id)
		}
	}
}

func newSessionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate session id: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	return enc.EncodeToString(b[:]), nil
}
