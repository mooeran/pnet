package tunnel

import (
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"pnet/internal/idlepressure"

	"github.com/libp2p/go-libp2p/core/network"
)

type failingReadWriter struct {
	err    error
	closed chan struct{}
}

func (rw *failingReadWriter) Read([]byte) (int, error) {
	if rw.err != nil {
		return 0, rw.err
	}
	<-rw.closed
	return 0, net.ErrClosed
}

func (rw *failingReadWriter) Write(p []byte) (int, error) { return len(p), nil }
func (rw *failingReadWriter) Close() error {
	select {
	case <-rw.closed:
	default:
		close(rw.closed)
	}
	return nil
}

func TestBiCopyErrorClosesBothDirections(t *testing.T) {
	left := &failingReadWriter{err: errors.New("reset"), closed: make(chan struct{})}
	right := &failingReadWriter{closed: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		biCopy(left, right)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("biCopy remained blocked after a copy error")
	}
	select {
	case <-right.closed:
	default:
		t.Fatal("biCopy did not close the opposite direction")
	}
}

func setTunnelIdleTestState(timeout time.Duration, streamBudget int) func() {
	originalManager := tunnelIdleManager
	originalTimeout := tunnelIdleTimeout
	tunnelIdleManager = idlepressure.NewManager()
	ConfigureIdlePolicy(streamBudget, timeout, timeout, timeout, 0.70, 0.90)
	return func() {
		tunnelIdleManager = originalManager
		tunnelIdleTimeout = originalTimeout
	}
}

func TestTunnelDecodeErrFields_StreamError(t *testing.T) {
	err := &network.StreamError{
		ErrorCode:      network.StreamResourceLimitExceeded,
		Remote:         true,
		TransportError: errors.New("stream reset by remote"),
	}

	fields := tunnelDecodeErrFields(err)

	if got := fields["stream_reset_code"]; got != "0x1002" {
		t.Fatalf("stream_reset_code = %v, want 0x1002", got)
	}
	if got := fields["stream_reset_code_num"]; got != uint32(network.StreamResourceLimitExceeded) {
		t.Fatalf("stream_reset_code_num = %v, want %d", got, uint32(network.StreamResourceLimitExceeded))
	}
	if got := fields["stream_reset_remote"]; got != true {
		t.Fatalf("stream_reset_remote = %v, want true", got)
	}
	if got := fields["stream_transport_error"]; got != "stream reset by remote" {
		t.Fatalf("stream_transport_error = %v, want stream reset by remote", got)
	}
}

func TestTunnelDecodeErrFields_WrappedStreamError(t *testing.T) {
	err := errors.Join(errors.New("read tunnel response"), &network.StreamError{
		ErrorCode: network.StreamProtocolViolation,
		Remote:    false,
	})

	fields := tunnelDecodeErrFields(err)

	if got := fields["stream_reset_code"]; got != "0x1004" {
		t.Fatalf("stream_reset_code = %v, want 0x1004", got)
	}
	if got := fields["stream_reset_remote"]; got != false {
		t.Fatalf("stream_reset_remote = %v, want false", got)
	}
}

func TestIsStreamResourceLimitError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "local resource manager", err: fmt.Errorf("open stream: %w", network.ErrResourceLimitExceeded), want: true},
		{name: "remote stream reset", err: fmt.Errorf("read response: %w", &network.StreamError{ErrorCode: network.StreamResourceLimitExceeded, Remote: true}), want: true},
		{name: "other stream reset", err: &network.StreamError{ErrorCode: network.StreamProtocolViolation}, want: false},
		{name: "other error", err: errors.New("connection closed"), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isStreamResourceLimitError(tt.err); got != tt.want {
				t.Fatalf("isStreamResourceLimitError() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCopyWithIdleTimeoutKeepsOneWayTrafficAlive(t *testing.T) {
	leftClient, leftTunnel := net.Pipe()
	rightTunnel, rightServer := net.Pipe()
	defer leftClient.Close()
	defer leftTunnel.Close()
	defer rightTunnel.Close()
	defer rightServer.Close()

	restore := setTunnelIdleTestState(50*time.Millisecond, 1)
	defer restore()

	done := make(chan struct{})
	go func() {
		defer close(done)
		copyWithIdleTimeout(leftTunnel, rightTunnel)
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
		t.Fatal("copyWithIdleTimeout exited during active one-way traffic")
	default:
	}
}

func TestCopyWithIdleTimeoutClosesIdleConnectionsUnderPressure(t *testing.T) {
	leftClient, leftTunnel := net.Pipe()
	rightTunnel, rightServer := net.Pipe()
	defer leftClient.Close()
	defer rightServer.Close()

	restore := setTunnelIdleTestState(50*time.Millisecond, 1)
	defer restore()

	done := make(chan struct{})
	go func() {
		defer close(done)
		copyWithIdleTimeout(leftTunnel, rightTunnel)
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("copyWithIdleTimeout did not exit after idle timeout")
	}
}

func TestCopyWithIdleTimeoutClosesIdleConnectionsWithHighStreamBudget(t *testing.T) {
	leftClient, leftTunnel := net.Pipe()
	rightTunnel, rightServer := net.Pipe()
	defer leftClient.Close()
	defer rightServer.Close()

	restore := setTunnelIdleTestState(50*time.Millisecond, 100)
	defer restore()

	done := make(chan struct{})
	go func() {
		defer close(done)
		copyWithIdleTimeout(leftTunnel, rightTunnel)
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("copyWithIdleTimeout did not exit after idle timeout")
	}
}
