package httptun

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"sync"
	"time"
)

type downState uint8

const (
	downWaiting downState = iota
	downActive
	downFinished
)

type session struct {
	id          string
	secret      [secretSize]byte
	conn        net.Conn
	ctx         context.Context
	cancel      context.CancelFunc
	server      *Server
	observation *sessionObservation

	mu         sync.Mutex
	state      downState
	token      [downTokenSize]byte
	bindUntil  time.Time
	bindTimer  *time.Timer
	idleTimer  *time.Timer
	lastData   time.Time
	uploading  bool
	upFinished bool
	nextSeq    uint64
	rotating   bool
}

func (x *session) close(cause sessionCause) {
	x.mu.Lock()
	defer x.unlockAndReport()
	x.closeLocked(cause)
}

func (x *session) unlockAndReport() {
	closed := x.ctx.Err() != nil
	x.mu.Unlock()
	if closed {
		x.observation.report()
	}
}

func (x *session) closeLocked(cause sessionCause) {
	if x.ctx.Err() != nil {
		return
	}
	if x.server.ctx.Err() != nil {
		cause = sessionCause{stage: "session", kind: endStopped}
	}
	x.observation.seal(cause)
	x.cancel()
	x.bindTimer.Stop()
	x.idleTimer.Stop()
	x.server.mu.Lock()
	delete(x.server.sessions, x.id)
	if !x.uploading {
		x.server.slots--
	}
	x.server.mu.Unlock()
	_ = x.conn.Close()
}

func (x *session) waitForDown(grace time.Duration) {
	x.state = downWaiting
	x.rotating = true
	x.bindUntil = time.Now().Add(grace)
	x.bindTimer.Reset(grace)
}

func (x *session) checkBinding() {
	x.mu.Lock()
	defer x.unlockAndReport()
	if x.ctx.Err() == nil && x.state == downWaiting && !time.Now().Before(x.bindUntil) {
		x.closeLocked(sessionCause{stage: x.bindStage(), kind: endTimeout, reason: "bind_deadline"})
	}
}

func (x *session) bindStage() string {
	if x.rotating {
		return "down_rotate_bind"
	}
	return "down_bind"
}

func (x *session) acceptDown(token []byte) (time.Time, bool) {
	x.mu.Lock()
	defer x.unlockAndReport()
	if x.ctx.Err() != nil || subtle.ConstantTimeCompare(token, x.token[:]) != 1 {
		return time.Time{}, false
	}
	if x.state != downWaiting || !time.Now().Before(x.bindUntil) {
		x.observation.status(opDown, http.StatusConflict)
		cause := sessionCause{stage: x.bindStage(), kind: endProtocol, reason: "duplicate_binding"}
		if x.state == downWaiting {
			cause.kind, cause.reason = endTimeout, "bind_deadline"
		}
		x.closeLocked(cause)
		return time.Time{}, false
	}
	x.state = downActive
	x.observation.rotation(rotateNext)
	x.bindTimer.Stop()
	return time.Now(), true
}

func (x *session) rotate(next [downTokenSize]byte) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ctx.Err() == nil {
		x.token = next
		x.waitForDown(x.server.cfg.rotateGrace)
	}
}

func (x *session) touch() {
	x.mu.Lock()
	x.lastData = time.Now()
	x.mu.Unlock()
}

func (x *session) checkIdle() {
	x.mu.Lock()
	defer x.unlockAndReport()
	if x.ctx.Err() != nil {
		return
	}
	left := time.Until(x.lastData.Add(x.server.cfg.SessionIdleTimeout))
	if left <= 0 {
		x.closeLocked(sessionCause{stage: "session_idle", kind: endTimeout, reason: "no_data"})
		return
	}
	x.idleTimer.Reset(left)
}

func (x *session) beginUpload(seq uint64) bool {
	x.mu.Lock()
	defer x.unlockAndReport()
	if x.ctx.Err() != nil {
		return false
	}
	if x.uploading || x.upFinished || seq != x.nextSeq {
		x.observation.status(opUp, http.StatusConflict)
		x.closeLocked(sessionCause{stage: "up_sequence", kind: endProtocol, reason: "upload_conflict"})
		return false
	}
	x.uploading = true
	x.observation.upload()
	return true
}

func (x *session) finishUpload(fin, success bool) {
	x.mu.Lock()
	defer x.unlockAndReport()
	x.uploading = false
	if x.ctx.Err() != nil {
		x.server.mu.Lock()
		x.server.slots--
		x.server.mu.Unlock()
		return
	}
	if !success {
		x.closeLocked(sessionCause{stage: "up_request", kind: endTransport, reason: "request_aborted"})
		return
	}
	x.nextSeq++
	if fin {
		x.upFinished = true
		if x.state == downFinished {
			x.closeLocked(sessionCause{stage: "session", kind: endNormal})
		}
	}
}

func (x *session) finishDown() {
	x.mu.Lock()
	defer x.unlockAndReport()
	x.state = downFinished
	if x.upFinished {
		x.closeLocked(sessionCause{stage: "session", kind: endNormal})
	}
}
