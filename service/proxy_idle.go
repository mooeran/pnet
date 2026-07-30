package service

import (
	"io"
	"net"
	"sync"
	"time"

	"pnet/internal/idlepressure"
)

var proxyIdleTimeout = 10 * time.Minute
var proxyIdleManager = idlepressure.NewManager()

type idleActivityConn struct {
	net.Conn
	tracker *idlepressure.Tracker
}

func (c idleActivityConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.tracker.Touch()
	}
	c.tracker.CloseOnTimeout(err)
	return n, err
}

func (c idleActivityConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.tracker.Touch()
	}
	c.tracker.CloseOnTimeout(err)
	return n, err
}

// CloseWrite forwards the half-close to the underlying connection so the peer
// observes EOF; connections without half-close support are fully closed.
func (c idleActivityConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func proxyBidirectionalCopy(left, right net.Conn) {
	if proxyIdleTimeout <= 0 {
		copyUntilClosed(left, right)
		return
	}
	tracker := proxyIdleManager.NewTracker(func(error) {
		_ = left.Close()
		_ = right.Close()
	}, left, right)
	defer tracker.Close()
	copyUntilClosed(idleActivityConn{Conn: left, tracker: tracker}, idleActivityConn{Conn: right, tracker: tracker})
}

func configureProxyIdle(timeout time.Duration) {
	proxyIdleTimeout = timeout
	proxyIdleManager.Configure(idlepressure.Policy{NormalTimeout: timeout})
}

// copyUntilClosed runs bidirectional copy between left and right.
//
// When a direction finishes cleanly (the source reached EOF, io.Copy returns
// nil) we only half-close the destination's write side, so the peer sees EOF
// while the opposite direction keeps flowing — this preserves TCP half-open
// semantics (e.g. a client that finished its request still receives the reply).
// When a direction fails with an error we tear both connections down so the
// other io.Copy cannot block forever on a dead peer.
func copyUntilClosed(left, right net.Conn) {
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = left.Close()
			_ = right.Close()
		})
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(left, right); err != nil {
			closeBoth()
			return
		}
		halfCloseWrite(left)
	}()

	if _, err := io.Copy(right, left); err != nil {
		closeBoth()
	} else {
		halfCloseWrite(right)
	}
	<-done
}

// halfCloseWrite closes only the write side of c when supported, propagating
// EOF to the peer without dropping data still in flight from the other
// direction. Connections without half-close support are fully closed.
func halfCloseWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}
