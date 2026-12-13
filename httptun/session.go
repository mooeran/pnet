package httptun

import (
	"context"
	"crypto/subtle"
	"net"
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
	id     string
	secret [secretSize]byte
	conn   net.Conn
	ctx    context.Context
	cancel context.CancelFunc
	server *Server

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
}

func (x *session) close() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.closeLocked()
}

func (x *session) closeLocked() {
	if x.ctx.Err() != nil {
		return
	}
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
	x.bindUntil = time.Now().Add(grace)
	x.bindTimer.Reset(grace)
}

func (x *session) checkBinding() {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ctx.Err() == nil && x.state == downWaiting && !time.Now().Before(x.bindUntil) {
		x.closeLocked()
	}
}

func (x *session) acceptDown(token []byte) (time.Time, bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ctx.Err() != nil || subtle.ConstantTimeCompare(token, x.token[:]) != 1 {
		return time.Time{}, false
	}
	if x.state != downWaiting || !time.Now().Before(x.bindUntil) {
		x.closeLocked()
		return time.Time{}, false
	}
	x.state = downActive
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
	defer x.mu.Unlock()
	if x.ctx.Err() != nil {
		return
	}
	left := time.Until(x.lastData.Add(x.server.cfg.SessionIdleTimeout))
	if left <= 0 {
		x.closeLocked()
		return
	}
	x.idleTimer.Reset(left)
}

func (x *session) beginUpload(seq uint64) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ctx.Err() != nil {
		return false
	}
	if x.uploading || x.upFinished || seq != x.nextSeq {
		x.closeLocked()
		return false
	}
	x.uploading = true
	return true
}

func (x *session) finishUpload(fin, success bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.uploading = false
	if x.ctx.Err() != nil {
		x.server.mu.Lock()
		x.server.slots--
		x.server.mu.Unlock()
		return
	}
	if !success {
		x.closeLocked()
		return
	}
	x.nextSeq++
	if fin {
		x.upFinished = true
		if x.state == downFinished {
			x.closeLocked()
		}
	}
}

func (x *session) finishDown() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.state = downFinished
	if x.upFinished {
		x.closeLocked()
	}
}
