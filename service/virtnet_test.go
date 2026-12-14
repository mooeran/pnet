package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestVirtServerRepeatedClosePreservesReplacement(t *testing.T) {
	mgr := NewVirtSrvMgr(t.Context())
	t.Cleanup(func() { _ = mgr.Close() })
	const addr = "@replacement:123"
	old, err := mgr.Listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := mgr.Listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = replacement.Close() })
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	conn, err := mgr.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	accepted, err := replacement.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
}

func TestVirtPipeWriteAppliesBackpressure(t *testing.T) {
	pipe := NewVirtPipe(context.Background())
	defer pipe.Close()
	payload := bytes.Repeat([]byte{0x5a}, virtPipeBufferLimit+1)
	type writeResult struct {
		n   int
		err error
	}
	done := make(chan writeResult, 1)
	go func() {
		n, err := pipe.Write(payload)
		done <- writeResult{n: n, err: err}
	}()

	select {
	case result := <-done:
		t.Fatalf("write bypassed backpressure: n=%d err=%v", result.n, result.err)
	case <-time.After(50 * time.Millisecond):
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(pipe, got[:virtPipeBufferLimit]); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-done:
		if result.n != len(payload) || result.err != nil {
			t.Fatalf("write result: n=%d err=%v", result.n, result.err)
		}
	case <-time.After(time.Second):
		t.Fatal("write did not resume after buffer space became available")
	}
	if _, err := io.ReadFull(pipe, got[virtPipeBufferLimit:]); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("bounded pipe corrupted payload")
	}
}

func TestVirtPipeUsesConfiguredBufferLimit(t *testing.T) {
	const limit = 256 * 1024
	pipe := newVirtPipe(context.Background(), limit)
	defer pipe.Close()
	done := make(chan error, 1)
	go func() {
		_, err := pipe.Write(make([]byte, limit+1))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("write bypassed configured backpressure: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if _, err := io.CopyN(io.Discard, pipe, limit); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("write did not resume after configured buffer drained")
	}
}

func TestVirtPipeCloseWriteUnblocksWaitingWriter(t *testing.T) {
	pipe := NewVirtPipe(context.Background())
	defer pipe.Close()
	if n, err := pipe.Write(make([]byte, virtPipeBufferLimit)); err != nil || n != virtPipeBufferLimit {
		t.Fatalf("fill pipe: n=%d err=%v", n, err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := pipe.Write([]byte{1})
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("write did not block: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if err := pipe.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked write error=%v, want net.ErrClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("CloseWrite did not unblock waiting writer")
	}
}

func TestVirtConnHalfClosePreservesBufferedReverseTraffic(t *testing.T) {
	mgr := NewVirtSrvMgr(context.Background())
	defer mgr.Close()
	listener, err := mgr.Listen("@half-close-test")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := mgr.Dial("@half-close-test")
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	response := bytes.Repeat([]byte("virt-response-"), 8192)
	done := make(chan error, 1)
	go func() {
		request, readErr := io.ReadAll(server)
		if readErr != nil {
			done <- readErr
			return
		}
		if string(request) != "request" {
			done <- io.ErrUnexpectedEOF
			return
		}
		if _, writeErr := server.Write(response); writeErr != nil {
			done <- writeErr
			return
		}
		done <- server.(*VirtConn).CloseWrite()
	}()
	if _, err := client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := client.(*VirtConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, response) {
		t.Fatalf("response mismatch: got=%d want=%d", len(got), len(response))
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestVirtPipeReadDeadlineWakesEmptyPipe(t *testing.T) {
	pipe := NewVirtPipe(t.Context())
	defer pipe.Close()
	pending := make(chan error, 1)
	go func() {
		var buf [1]byte
		_, err := pipe.Read(buf[:])
		pending <- err
	}()
	_ = pipe.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	select {
	case err := <-pending:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("read returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("read stayed blocked past its deadline")
	}

	_ = pipe.SetReadDeadline(time.Time{})
	if _, err := pipe.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if _, err := pipe.Read(buf[:]); err != nil || buf[0] != 42 {
		t.Fatalf("read after clearing deadline: %v, %v", buf, err)
	}
}
