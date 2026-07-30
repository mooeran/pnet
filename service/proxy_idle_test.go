package service

import (
	"io"
	"net"
	"testing"
	"time"

	"pnet/internal/idlepressure"
)

func setProxyIdleTestState(timeout time.Duration, streamBudget int) func() {
	_ = streamBudget
	originalManager := proxyIdleManager
	originalTimeout := proxyIdleTimeout
	proxyIdleManager = idlepressure.NewManager()
	configureProxyIdle(timeout)
	return func() {
		proxyIdleManager = originalManager
		proxyIdleTimeout = originalTimeout
	}
}

func TestProxyBidirectionalCopyClosesIdleConnections(t *testing.T) {
	leftClient, leftProxy := net.Pipe()
	rightProxy, rightServer := net.Pipe()
	defer leftClient.Close()
	defer rightServer.Close()

	restore := setProxyIdleTestState(50*time.Millisecond, 1)
	defer restore()

	done := make(chan struct{})
	go func() {
		defer close(done)
		proxyBidirectionalCopy(leftProxy, rightProxy)
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("proxyBidirectionalCopy did not exit after idle timeout")
	}
}

func TestProxyBidirectionalCopyKeepsOneWayTrafficAlive(t *testing.T) {
	leftClient, leftProxy := net.Pipe()
	rightProxy, rightServer := net.Pipe()
	defer leftClient.Close()
	defer leftProxy.Close()
	defer rightProxy.Close()
	defer rightServer.Close()

	restore := setProxyIdleTestState(50*time.Millisecond, 1)
	defer restore()

	done := make(chan struct{})
	go func() {
		defer close(done)
		proxyBidirectionalCopy(leftProxy, rightProxy)
	}()

	writeDone := make(chan error, 1)
	go func() {
		defer close(writeDone)
		for index := 0; index < 5; index++ {
			if _, err := leftClient.Write([]byte{byte('a' + index)}); err != nil {
				writeDone <- err
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		writeDone <- nil
	}()

	buf := make([]byte, 5)
	if err := rightServer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if _, err := io.ReadFull(rightServer, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(buf) != "abcde" {
		t.Fatalf("forwarded data = %q, want abcde", string(buf))
	}

	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("writer failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("writer did not finish")
	}

	select {
	case <-done:
		t.Fatal("proxyBidirectionalCopy exited during active one-way traffic")
	default:
	}
}

func tcpConnPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	type acceptResult struct {
		conn net.Conn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, err := ln.Accept()
		accepted <- acceptResult{conn: conn, err: err}
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	res := <-accepted
	if res.err != nil {
		t.Fatalf("accept: %v", res.err)
	}
	return client, res.conn
}

func TestProxyBidirectionalCopyHalfCloseOnEOF(t *testing.T) {
	restore := setProxyIdleTestState(0, 0)
	defer restore()

	leftClient, leftProxy := tcpConnPair(t)
	rightProxy, rightServer := tcpConnPair(t)
	defer leftClient.Close()
	defer leftProxy.Close()
	defer rightProxy.Close()
	defer rightServer.Close()

	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		proxyBidirectionalCopy(leftProxy, rightProxy)
	}()

	if _, err := leftClient.Write([]byte("ping")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := leftClient.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}

	if err := rightServer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("server SetReadDeadline: %v", err)
	}
	got, err := io.ReadAll(rightServer)
	if err != nil {
		t.Fatalf("server read: %v", err)
	}
	if string(got) != "ping" {
		t.Fatalf("server received %q, want ping (half-close did not propagate)", string(got))
	}

	if _, err := rightServer.Write([]byte("pong")); err != nil {
		t.Fatalf("server write: %v", err)
	}
	if err := rightServer.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("server CloseWrite: %v", err)
	}

	if err := leftClient.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("client SetReadDeadline: %v", err)
	}
	reply, err := io.ReadAll(leftClient)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(reply) != "pong" {
		t.Fatalf("client received %q, want pong", string(reply))
	}

	select {
	case <-copyDone:
	case <-time.After(2 * time.Second):
		t.Fatal("proxyBidirectionalCopy did not return after both sides half-closed")
	}
}

func TestProxyBidirectionalCopyClosesBothOnError(t *testing.T) {
	restore := setProxyIdleTestState(0, 0)
	defer restore()

	leftClient, leftProxy := tcpConnPair(t)
	rightProxy, rightServer := tcpConnPair(t)
	defer leftClient.Close()
	defer rightServer.Close()

	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		proxyBidirectionalCopy(leftProxy, rightProxy)
	}()

	// Abort one side hard so its io.Copy returns an error rather than EOF;
	// the proxy must tear down the other side instead of blocking forever.
	if err := leftClient.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatalf("SetLinger: %v", err)
	}
	if err := leftClient.Close(); err != nil {
		t.Fatalf("client close: %v", err)
	}

	if err := rightServer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("server SetReadDeadline: %v", err)
	}
	if _, err := io.ReadAll(rightServer); err != nil {
		// A read error (e.g. connection reset) is acceptable; the point is the
		// server side must not hang.
	}

	select {
	case <-copyDone:
	case <-time.After(2 * time.Second):
		t.Fatal("proxyBidirectionalCopy did not return after one side errored")
	}
}

func TestProxyBidirectionalCopyClosesIdleConnectionsWithHighStreamBudget(t *testing.T) {
	leftClient, leftProxy := net.Pipe()
	rightProxy, rightServer := net.Pipe()
	defer leftClient.Close()
	defer rightServer.Close()

	restore := setProxyIdleTestState(50*time.Millisecond, 100)
	defer restore()

	done := make(chan struct{})
	go func() {
		defer close(done)
		proxyBidirectionalCopy(leftProxy, rightProxy)
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("proxyBidirectionalCopy did not exit after idle timeout")
	}
}
