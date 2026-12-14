// virtnet implements in-process virtual listening ports for pnet.
//
// Virtual addresses start with '@' (e.g. "@myservice").  Any service that
// accepts a listen address can use a virtual address instead of a real TCP or
// Unix socket; callers on the same node connect via VSMgr.Dial.
//
// This is particularly useful for:
//   - ftun entries with target "@name" (forward into a local virtual port)
//   - resource entries with type "virt" and target "@name" (expose a virtual
//     port through the p2p tunnel)
//   - proxy services that should only be reachable in-process
//
// The implementation is adapted from cmd/xmgr/service/virtnet.go.

package service

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"pnet/config"
)

const (
	actReadPipe = iota + 1
	actWritePipe
	actPipeCount

	// Keep virtual connections bounded. Writers block once the peer falls this
	// far behind, propagating normal TCP-style backpressure upstream.
	virtPipeBufferLimit = config.DefaultVirtualNetworkBufferSize
)

// NetDialer abstracts TCP/Unix/virtual dial operations.
type NetDialer interface {
	Dial(network, address string) (net.Conn, error)
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// NetDialContextFunc implements NetDialer via a context-aware function.
type NetDialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f NetDialContextFunc) Dial(network, address string) (net.Conn, error) {
	return f(context.Background(), network, address)
}

func (f NetDialContextFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// VirtSrvMgr manages in-process virtual listening addresses (e.g. "@name").
type VirtSrvMgr struct {
	listners   map[string]*VirtServer
	locker     sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	id         int64
	bufferSize int
}

// VSMgr is the package-level virtual-server manager, initialised by InitVSMgr.
var VSMgr *VirtSrvMgr

// InitVSMgr initialises the global VSMgr. It is idempotent; subsequent calls
// are no-ops. ctx should be the process root context (or context.Background).
func InitVSMgr(ctx context.Context, bufferSize ...int) {
	if VSMgr == nil {
		if ctx == nil {
			ctx = context.Background()
		}
		// Use a non-cancellable child so that unrelated context cancellations
		// (e.g. per-request timeouts) don't tear down virtual listeners.
		limit := virtPipeBufferLimit
		if len(bufferSize) > 0 && bufferSize[0] > 0 {
			limit = bufferSize[0]
		}
		VSMgr = NewVirtSrvMgrWithBufferSize(context.WithoutCancel(ctx), limit)
	}
}

// NetListen creates a listener on addr.  If addr starts with '@' it creates a
// virtual listener via VSMgr; otherwise it delegates to streamListen (TCP or
// Unix socket).  VSMgr must be initialised before using '@' addresses.
func NetListen(addr string) (net.Listener, error) {
	if VSMgr != nil {
		return VSMgr.Listen(addr)
	}
	return streamListen(addr)
}

// NetDialerWithTimeout returns a NetDialer that handles virtual, Unix and TCP
// addresses.  '@'-prefixed addresses are routed to VSMgr when initialised.
func NetDialerWithTimeout(timeout time.Duration) NetDialer {
	if VSMgr != nil {
		return VSMgr.NetDialer(timeout)
	}
	d := &net.Dialer{Timeout: timeout}
	return NetDialContextFunc(d.DialContext)
}

// netVirtDial dials addr; '@'-prefixed addresses use VSMgr, everything else
// falls back to streamDial (Unix or TCP).
func netVirtDial(ctx context.Context, addr string) (net.Conn, error) {
	if VSMgr != nil && isVirtAddr(addr) {
		return VSMgr.dial(ctx, addr)
	}
	return streamDial(ctx, addr)
}

// NewVirtSrvMgr creates a new manager using the provided context.
func NewVirtSrvMgr(ctx context.Context) *VirtSrvMgr {
	return NewVirtSrvMgrWithBufferSize(ctx, virtPipeBufferLimit)
}

// NewVirtSrvMgrWithBufferSize creates a manager whose virtual connections use
// the provided per-direction buffer limit.
func NewVirtSrvMgrWithBufferSize(ctx context.Context, bufferSize int) *VirtSrvMgr {
	ctx, cancel := context.WithCancel(ctx)
	if bufferSize <= 0 {
		bufferSize = virtPipeBufferLimit
	}
	return &VirtSrvMgr{
		ctx:        ctx,
		cancel:     cancel,
		listners:   make(map[string]*VirtServer),
		bufferSize: bufferSize,
	}
}

func (m *VirtSrvMgr) serverByName(name string) *VirtServer {
	m.locker.Lock()
	defer m.locker.Unlock()
	ln, ok := m.listners[name]
	if !ok {
		return nil
	}
	return ln
}

func isVirtAddr(addr string) bool {
	return len(addr) > 0 && addr[0] == '@'
}

// Dial connects to a virtual listener registered under addr (e.g. "@name").
func (m *VirtSrvMgr) Dial(addr string) (net.Conn, error) {
	return m.dial(context.Background(), addr)
}

func (m *VirtSrvMgr) NetDialer(timeout time.Duration) NetDialer {
	d := net.Dialer{Timeout: timeout}
	return NetDialContextFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if isVirtAddr(addr) {
			return m.dial(ctx, addr)
		}
		if strings.HasPrefix(addr, "/") {
			return net.Dial("unix", addr)
		}
		return d.DialContext(ctx, network, addr)
	})
}

func (m *VirtSrvMgr) dial(ctx context.Context, addr string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	srv := m.serverByName(addr)
	if srv == nil {
		// Preserve the host:port alias when no listener has that exact name.
		if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
			srv = m.serverByName(host)
		}
	}
	if srv == nil {
		return nil, fmt.Errorf("virtnet: no listener registered for %v", addr)
	}
	p1 := newVirtPipe(srv.ctx, m.bufferSize)
	p2 := newVirtPipe(srv.ctx, m.bufferSize)
	id := atomic.AddInt64(&m.id, 1)
	clientConn := newVirtConn(srv.ctx, addr, p1, p2)
	serverConn := newVirtConn(m.ctx, addr, p2, p1)
	clientConn.isClient = true
	clientConn.id = id
	serverConn.id = id
	clientConn.peerConn = serverConn
	serverConn.peerConn = clientConn

	var err error
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case <-srv.ctx.Done():
		err = fmt.Errorf("virtnet: listener %v is closed", addr)
	case srv.accept <- serverConn:
		return clientConn, nil
	}
	_ = clientConn.Close()
	_ = serverConn.Close()
	return nil, err
}

// Listen returns a listener for addr.  If addr starts with '@' a virtual
// listener is created; otherwise streamListen is used.
func (m *VirtSrvMgr) Listen(addr string) (net.Listener, error) {
	if !isVirtAddr(addr) {
		return streamListen(addr)
	}
	m.locker.Lock()
	defer m.locker.Unlock()
	_, ok := m.listners[addr]
	if ok {
		return nil, fmt.Errorf("virtnet: listener %v already registered", addr)
	}
	accept := make(chan net.Conn, 8)
	srv := NewVirtServer(m, addr, accept)
	m.listners[addr] = srv
	log.Debugf("pnet virtnet listen at %v", addr)
	return srv, nil
}

func (m *VirtSrvMgr) removeServer(srv *VirtServer) {
	m.locker.Lock()
	defer m.locker.Unlock()
	if m.listners[srv.name] == srv {
		delete(m.listners, srv.name)
	}
}

// Close shuts down the manager and all virtual listeners.
func (m *VirtSrvMgr) Close() error {
	m.cancel()
	return nil
}

// ---------------------------------------------------------------------------
// VirtPipe — in-process unidirectional byte pipe
// ---------------------------------------------------------------------------

type VirtAction struct {
	action  int
	buf     []byte
	retErr  chan error
	retSize int
}

type VirtPipe struct {
	ctx    context.Context
	cancel context.CancelFunc
	evt    chan struct{}
	buf    bytes.Buffer

	pendingActions [actPipeCount][]*VirtAction

	locker           sync.Mutex
	readTimeout      time.Time
	writeTimeout     time.Time
	writeClosed      bool
	readEOF          bool
	bufferedBytes    int
	queuedWriteBytes int
	spaceWaiters     int
	spaceNotify      chan struct{}
	bufferLimit      int
}

func NewVirtPipe(ctx context.Context) *VirtPipe {
	return newVirtPipe(ctx, virtPipeBufferLimit)
}

func newVirtPipe(ctx context.Context, bufferLimit int) *VirtPipe {
	ctx, cancel := context.WithCancel(ctx)
	if bufferLimit <= 0 {
		bufferLimit = virtPipeBufferLimit
	}
	p := &VirtPipe{
		ctx:         ctx,
		cancel:      cancel,
		evt:         make(chan struct{}, 1),
		spaceNotify: make(chan struct{}),
		bufferLimit: bufferLimit,
	}
	for i := actReadPipe; i < actPipeCount; i++ {
		p.pendingActions[i] = []*VirtAction{}
	}
	go p.run()
	return p
}

func (p *VirtPipe) checkReadTimeout() {
	p.locker.Lock()
	if p.readTimeout.IsZero() || time.Now().Before(p.readTimeout) {
		p.locker.Unlock()
		return
	}
	actions := p.pendingActions[actReadPipe]
	p.pendingActions[actReadPipe] = nil
	p.locker.Unlock()
	for _, action := range actions {
		select {
		case <-p.ctx.Done():
			return
		case action.retErr <- os.ErrDeadlineExceeded:
		}
	}
}

func (p *VirtPipe) processReadActions() {
	if p.buf.Len() <= 0 {
		if p.isWriteClosed() {
			p.finishPendingReads(io.EOF)
			return
		}
		p.checkReadTimeout()
		return
	}
	for {
		select {
		case <-p.ctx.Done():
			return
		default:
		}
		action := p.popAction(actReadPipe)
		if action == nil {
			return
		}
		n, err := p.buf.Read(action.buf)
		action.retSize = n
		p.locker.Lock()
		p.bufferedBytes -= n
		p.notifySpaceLocked()
		p.locker.Unlock()
		action.retErr <- err
		if p.buf.Len() <= 0 {
			if p.isWriteClosed() {
				p.finishPendingReads(io.EOF)
			}
			return
		}
	}
}

func (p *VirtPipe) isWriteClosed() bool {
	p.locker.Lock()
	defer p.locker.Unlock()
	return p.writeClosed
}

func (p *VirtPipe) finishPendingReads(err error) {
	p.locker.Lock()
	p.readEOF = true
	actions := p.pendingActions[actReadPipe]
	p.pendingActions[actReadPipe] = nil
	p.locker.Unlock()
	for _, action := range actions {
		action.retErr <- err
	}
}

func (p *VirtPipe) isReadEOF() bool {
	p.locker.Lock()
	defer p.locker.Unlock()
	return p.readEOF
}

func (p *VirtPipe) Close() error {
	p.cancel()
	return nil
}

// CloseWrite prevents future writes and lets the reader drain buffered data
// before observing EOF. The opposite VirtPipe remains usable.
func (p *VirtPipe) CloseWrite() error {
	p.locker.Lock()
	if p.writeClosed {
		p.locker.Unlock()
		return nil
	}
	p.writeClosed = true
	p.notifySpaceLocked()
	p.locker.Unlock()
	select {
	case <-p.ctx.Done():
		return net.ErrClosed
	default:
	}
	p.signal()
	return nil
}

func (p *VirtPipe) processWriteActions() {
	for {
		select {
		case <-p.ctx.Done():
			return
		default:
		}
		action := p.popAction(actWritePipe)
		if action == nil {
			return
		}
		n, err := p.buf.Write(action.buf)
		action.retSize = n
		p.locker.Lock()
		p.queuedWriteBytes -= len(action.buf)
		p.bufferedBytes += n
		p.locker.Unlock()
		action.retErr <- err
	}
}

func (p *VirtPipe) popAction(op int) *VirtAction {
	p.locker.Lock()
	defer p.locker.Unlock()
	var ret *VirtAction
	actions := p.pendingActions[op]
	if len(actions) > 0 {
		ret = actions[0]
		p.pendingActions[op] = actions[1:]
	}
	return ret
}

func (p *VirtPipe) signal() {
	select {
	case p.evt <- struct{}{}:
	default:
	}
}

func (p *VirtPipe) notifySpaceLocked() {
	if p.spaceWaiters == 0 {
		return
	}
	close(p.spaceNotify)
	p.spaceNotify = make(chan struct{})
}

func (p *VirtPipe) run() {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		p.locker.Lock()
		var readDeadline <-chan time.Time
		if len(p.pendingActions[actReadPipe]) != 0 && !p.readTimeout.IsZero() {
			timer.Reset(time.Until(p.readTimeout))
			readDeadline = timer.C
		}
		p.locker.Unlock()

		select {
		case <-p.ctx.Done():
			return
		case <-p.evt:
		case <-readDeadline:
		}
		timer.Stop()
		p.processWriteActions()
		p.processReadActions()
		if p.isReadEOF() {
			return
		}
	}
}

func (p *VirtPipe) Read(buf []byte) (n int, err error) {
	action := &VirtAction{
		action: actReadPipe,
		buf:    buf,
		retErr: make(chan error, 1),
	}
	p.locker.Lock()
	if p.readEOF {
		p.locker.Unlock()
		return 0, io.EOF
	}
	p.pendingActions[action.action] = append(p.pendingActions[action.action], action)
	p.locker.Unlock()
	p.signal()
	for {
		select {
		case <-p.ctx.Done():
			return 0, net.ErrClosed
		case err := <-action.retErr:
			return action.retSize, err
		}
	}
}

func (p *VirtPipe) Write(buf []byte) (n int, err error) {
	for n < len(buf) {
		written, writeErr := p.writeSome(buf[n:])
		n += written
		if writeErr != nil {
			return n, writeErr
		}
		if written == 0 {
			return n, io.ErrNoProgress
		}
	}
	return n, nil
}

func (p *VirtPipe) writeSome(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	var action *VirtAction
	for action == nil {
		p.locker.Lock()
		if p.writeClosed {
			p.locker.Unlock()
			return 0, net.ErrClosed
		}
		available := p.bufferLimit - p.bufferedBytes - p.queuedWriteBytes
		if available > 0 {
			chunkSize := min(len(buf), available)
			action = &VirtAction{
				action: actWritePipe,
				buf:    buf[:chunkSize],
				retErr: make(chan error, 1),
			}
			p.pendingActions[action.action] = append(p.pendingActions[action.action], action)
			p.queuedWriteBytes += chunkSize
			p.locker.Unlock()
			break
		}
		notify := p.spaceNotify
		deadline := p.writeTimeout
		p.spaceWaiters++
		p.locker.Unlock()
		err := p.waitForWriteSpace(notify, deadline)
		p.locker.Lock()
		p.spaceWaiters--
		p.locker.Unlock()
		if err != nil {
			return 0, err
		}
	}
	p.signal()
	select {
	case <-p.ctx.Done():
		return 0, net.ErrClosed
	case err := <-action.retErr:
		return action.retSize, err
	}
}

func (p *VirtPipe) waitForWriteSpace(notify <-chan struct{}, deadline time.Time) error {
	if deadline.IsZero() {
		select {
		case <-p.ctx.Done():
			return net.ErrClosed
		case <-notify:
			return nil
		}
	}
	wait := time.Until(deadline)
	if wait <= 0 {
		return os.ErrDeadlineExceeded
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-p.ctx.Done():
		return net.ErrClosed
	case <-notify:
		return nil
	case <-timer.C:
		return os.ErrDeadlineExceeded
	}
}

func (p *VirtPipe) SetDeadline(t time.Time) error {
	if err := p.SetReadDeadline(t); err != nil {
		return err
	}
	return p.SetWriteDeadline(t)
}

func (p *VirtPipe) SetReadDeadline(t time.Time) error {
	p.locker.Lock()
	p.readTimeout = t
	p.locker.Unlock()
	p.signal()
	return nil
}

func (p *VirtPipe) SetWriteDeadline(t time.Time) error {
	p.locker.Lock()
	p.writeTimeout = t
	p.notifySpaceLocked()
	p.locker.Unlock()
	return nil
}

// ---------------------------------------------------------------------------
// VirtServer — net.Listener backed by a channel
// ---------------------------------------------------------------------------

type VirtServer struct {
	ctx    context.Context
	cancel context.CancelFunc
	mgr    *VirtSrvMgr
	accept chan net.Conn
	name   string
}

func NewVirtServer(mgr *VirtSrvMgr, name string, accept chan net.Conn) *VirtServer {
	ctx, cancel := context.WithCancel(mgr.ctx)
	return &VirtServer{
		ctx:    ctx,
		mgr:    mgr,
		cancel: cancel,
		accept: accept,
		name:   name,
	}
}

// Accept waits for and returns the next connection to the listener.
func (s *VirtServer) Accept() (net.Conn, error) {
	select {
	case <-s.ctx.Done():
		return nil, net.ErrClosed
	case conn := <-s.accept:
		return conn, nil
	}
}

// Close closes the listener, unblocking any waiting Accept calls.
func (s *VirtServer) Close() error {
	s.cancel()
	s.mgr.removeServer(s)
	return nil
}

// Addr implements net.Listener.
func (s *VirtServer) Addr() net.Addr  { return s }
func (s *VirtServer) Network() string { return "virt" }
func (s *VirtServer) String() string  { return s.name }

// ---------------------------------------------------------------------------
// VirtConn — net.Conn backed by two VirtPipes
// ---------------------------------------------------------------------------

type VirtConn struct {
	id       int64
	isClient bool
	peerConn *VirtConn
	pr       *VirtPipe
	pw       *VirtPipe
	ctx      context.Context
	cancel   context.CancelFunc
	name     string
}

func newVirtConn(ctx context.Context, name string, pr, pw *VirtPipe) *VirtConn {
	ctx, cancel := context.WithCancel(ctx)
	return &VirtConn{
		name:   name,
		pr:     pr,
		pw:     pw,
		ctx:    ctx,
		cancel: cancel,
	}
}

func (c *VirtConn) Read(b []byte) (n int, err error)  { return c.pr.Read(b) }
func (c *VirtConn) Write(b []byte) (n int, err error) { return c.pw.Write(b) }

func (c *VirtConn) Close() error {
	c.cancel()
	_ = c.pr.Close()
	return c.pw.CloseWrite()
}

// CloseWrite sends EOF to the peer's read side without closing the reverse
// direction, matching TCP half-close semantics.
func (c *VirtConn) CloseWrite() error { return c.pw.CloseWrite() }

func (c *VirtConn) LocalAddr() net.Addr  { return c }
func (c *VirtConn) RemoteAddr() net.Addr { return c.peerConn }
func (c *VirtConn) Network() string      { return "virt" }
func (c *VirtConn) String() string       { return c.name }

func (c *VirtConn) SetDeadline(t time.Time) error {
	c.pr.SetReadDeadline(t)
	c.pw.SetWriteDeadline(t)
	return nil
}

func (c *VirtConn) SetReadDeadline(t time.Time) error  { return c.pr.SetReadDeadline(t) }
func (c *VirtConn) SetWriteDeadline(t time.Time) error { return c.pw.SetWriteDeadline(t) }
