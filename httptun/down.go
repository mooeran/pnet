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

	rc := http.NewResponseController(w)
	var terminal atomic.Bool
	stopRequest := watch(r.Context(), func() {
		if terminal.Load() {
			// The terminal flush determines whether this response completed.
			_ = rc.SetWriteDeadline(time.Now())
			return
		}
		x.close()
	})
	stopWrite := watch(x.ctx, func() { _ = rc.SetWriteDeadline(time.Now()) })
	defer stopRequest()
	defer stopWrite()
	completed := false
	defer func() {
		if !completed {
			x.close()
		}
	}()

	rotateAt := started.Add(s.cfg.RotateInterval)
	rotateWriteBy := rotateAt.Add(rotationWriteTimeout)
	setWriteDeadline := func() bool {
		return rc.SetWriteDeadline(earlier(time.Now().Add(frameWriteTimeout), rotateWriteBy)) == nil && x.ctx.Err() == nil
	}
	send := func(typ FrameType, payload []byte) bool {
		return setWriteDeadline() && writeFrame(w, typ, payload) == nil && rc.Flush() == nil
	}
	finish := func(typ FrameType, payload []byte) {
		if r.Context().Err() != nil {
			panic(http.ErrAbortHandler)
		}
		terminal.Store(true)
		if !send(typ, payload) {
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
	if !setWriteDeadline() {
		panic(http.ErrAbortHandler)
	}
	w.WriteHeader(http.StatusOK)
	if rc.Flush() != nil || !send(FramePing, nil) {
		panic(http.ErrAbortHandler)
	}

	buf := make([]byte, s.cfg.MaxFrameSize)
	pingAt := time.Now().Add(s.cfg.pingInterval)
	for x.ctx.Err() == nil {
		now := time.Now()
		if !now.Before(rotateAt) {
			var next [downTokenSize]byte
			rand.Read(next[:])
			finish(FrameRotate, next[:])
			x.rotate(next)
			return
		}
		if !now.Before(pingAt) {
			if !send(FramePing, nil) {
				panic(http.ErrAbortHandler)
			}
			pingAt = time.Now().Add(s.cfg.pingInterval)
			continue
		}
		deadline := earlier(rotateAt, pingAt)
		if x.conn.SetReadDeadline(deadline) != nil {
			panic(http.ErrAbortHandler)
		}
		n, err := x.conn.Read(buf)
		if n != 0 {
			x.touch()
			if !send(FrameData, buf[:n]) {
				panic(http.ErrAbortHandler)
			}
			pingAt = time.Now().Add(s.cfg.pingInterval)
		}
		switch {
		case err == io.EOF:
			finish(FrameFIN, nil)
			x.finishDown()
			return
		case err == nil, errors.Is(err, os.ErrDeadlineExceeded):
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
