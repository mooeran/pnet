package httptun

import (
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

func (s *Server) handleDown(w http.ResponseWriter, r *http.Request, x *session, rawToken string) {
	token, err := tokenEncoding.DecodeString(rawToken)
	if err != nil || tokenEncoding.EncodeToString(token) != rawToken {
		token = nil
	}
	started, ok := x.acceptDown(token)
	if !ok {
		w.WriteHeader(http.StatusConflict)
		return
	}
	observation := x.observation
	observation.serverHTTP(r, opDown, 0)

	rc := http.NewResponseController(w)
	var terminal atomic.Bool
	stopRequest := watch(r.Context(), func() {
		if terminal.Load() {
			// The terminal flush determines whether this response completed.
			_ = rc.SetWriteDeadline(time.Now())
			return
		}
		x.close(sessionCause{stage: "down_request", kind: endCanceled})
	})
	stopWrite := watch(x.ctx, func() { _ = rc.SetWriteDeadline(time.Now()) })
	defer stopRequest()
	defer stopWrite()
	completed := false
	defer func() {
		if !completed {
			x.close(sessionCause{stage: "down_request", kind: endTransport, reason: "request_aborted"})
		}
	}()

	rotateAt := started.Add(s.cfg.RotateInterval)
	rotateWriteBy := rotateAt.Add(rotationWriteTimeout)
	setWriteDeadline := func(stage string) bool {
		if err := rc.SetWriteDeadline(earlier(time.Now().Add(frameWriteTimeout), rotateWriteBy)); err != nil {
			observation.httpFailure(x.ctx, stage, err, observedRoute{})
			return false
		}
		return x.ctx.Err() == nil
	}
	send := func(stage string, typ FrameType, payload []byte) bool {
		if !setWriteDeadline(stage) {
			return false
		}
		err := writeFrame(w, typ, payload)
		if err == nil {
			err = rc.Flush()
		}
		if err != nil {
			observation.httpFailure(x.ctx, stage, err, observedRoute{})
			return false
		}
		observation.frame(typ)
		if typ == FrameData {
			observation.data(opDown, len(payload))
		}
		if typ == FrameRotate {
			observation.rotation(rotateFrame)
		}
		return true
	}
	finish := func(stage string, typ FrameType, payload []byte) {
		if r.Context().Err() != nil {
			observation.failure(x.ctx, stage, endCanceled, "")
			panic(http.ErrAbortHandler)
		}
		terminal.Store(true)
		if !send(stage, typ, payload) {
			panic(http.ErrAbortHandler)
		}
		stopRequest()
		if !stopWrite() || x.ctx.Err() != nil {
			panic(http.ErrAbortHandler)
		}
		completed = true
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	if !setWriteDeadline("down_headers") {
		panic(http.ErrAbortHandler)
	}
	observation.status(opDown, http.StatusOK)
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		observation.httpFailure(x.ctx, "down_headers", err, observedRoute{})
		panic(http.ErrAbortHandler)
	}
	observation.rotation(rotateHeaders)
	if !send("down_first_ping", FramePing, nil) {
		panic(http.ErrAbortHandler)
	}
	observation.rotation(rotatePing)

	buf := make([]byte, s.cfg.MaxFrameSize)
	pingAt := time.Now().Add(s.cfg.pingInterval)
	for x.ctx.Err() == nil {
		now := time.Now()
		if !now.Before(rotateAt) {
			var next [downTokenSize]byte
			rand.Read(next[:])
			observation.rotation(rotateStart)
			finish("down_rotate_flush", FrameRotate, next[:])
			x.rotate(next)
			return
		}
		if !now.Before(pingAt) {
			if !send("down_ping", FramePing, nil) {
				panic(http.ErrAbortHandler)
			}
			pingAt = time.Now().Add(s.cfg.pingInterval)
			continue
		}
		deadline := earlier(rotateAt, pingAt)
		if err := x.conn.SetReadDeadline(deadline); err != nil {
			observation.failure(x.ctx, "down_target_read", endTarget, ioReason(err))
			panic(http.ErrAbortHandler)
		}
		n, err := x.conn.Read(buf)
		unexpected := err != nil && err != io.EOF && !errors.Is(err, os.ErrDeadlineExceeded)
		if unexpected {
			observation.failure(x.ctx, "down_target_read", endTarget, ioReason(err))
		}
		if n != 0 {
			x.touch()
			if !send("down_frame", FrameData, buf[:n]) {
				panic(http.ErrAbortHandler)
			}
			pingAt = time.Now().Add(s.cfg.pingInterval)
		}
		switch {
		case err == io.EOF:
			finish("down_fin_flush", FrameFIN, nil)
			x.finishDown()
			return
		case !unexpected:
		default:
			panic(http.ErrAbortHandler)
		}
	}
	panic(http.ErrAbortHandler)
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
