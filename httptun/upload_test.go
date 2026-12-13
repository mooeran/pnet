package httptun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type trackedUploadConn struct {
	net.Conn
	started chan struct{}
	eof     chan struct{}
	active  atomic.Int32
}

func (c *trackedUploadConn) Read(p []byte) (int, error) {
	c.active.Add(1)
	defer c.active.Add(-1)
	select {
	case c.started <- struct{}{}:
	default:
	}
	n, err := c.Conn.Read(p)
	if err == io.EOF {
		close(c.eof)
	}
	return n, err
}

type uploadRequest struct {
	seq    uint64
	frames []Frame
	ack    chan struct{}
}

func testUploadClient(t *testing.T, requests chan<- uploadRequest) *clientRequests {
	t.Helper()
	return &clientRequests{
		cfg: ClientConfig{ServerURL: "http://example.test", TunnelPath: "/tun", RequestTimeout: 4 * time.Second},
		httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			seqText := req.URL.Path[strings.LastIndexByte(req.URL.Path, '/')+1:]
			seq, err := strconv.ParseUint(seqText, 10, 64)
			if err != nil {
				return nil, err
			}
			body, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			if int64(len(body)) != req.ContentLength {
				t.Errorf("upload Content-Length = %d, wire body = %d", req.ContentLength, len(body))
			}
			event := uploadRequest{seq: seq, ack: make(chan struct{})}
			r := bytes.NewReader(body)
			for r.Len() > 0 {
				frame, err := readFrame(r, defaultFrameSize, FrameAuth, FrameData, FrameFIN)
				if err != nil {
					return nil, err
				}
				event.frames = append(event.frames, frame)
			}
			select {
			case requests <- event:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
			select {
			case <-event.ack:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
			var ack [8]byte
			binary.BigEndian.PutUint64(ack[:], seq)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(appendFrame(nil, FrameACK, ack[:]))),
			}, nil
		})},
	}
}

func requireUploadFrames(t *testing.T, req uploadRequest, seq uint64, data []byte, fin bool) {
	t.Helper()
	types := []FrameType{FrameAuth}
	if len(data) != 0 {
		types = append(types, FrameData)
	}
	if fin {
		types = append(types, FrameFIN)
	}
	if req.seq != seq || len(req.frames) != len(types) {
		t.Fatalf("upload %d: got sequence %d and %d frames, want %v", seq, req.seq, len(req.frames), types)
	}
	for i, want := range types {
		if req.frames[i].Type != want {
			t.Fatalf("upload %d frame %d: got %v, want %v", seq, i, req.frames[i].Type, want)
		}
	}
	if len(data) != 0 && !bytes.Equal(req.frames[1].Payload, data) {
		t.Fatalf("upload %d: payload differs", seq)
	}
}

func countBatchesWithoutPrefetch(t *testing.T, x clientSession, data []byte, fragmentSize int) int {
	t.Helper()
	inside, outside := net.Pipe()
	defer inside.Close()
	defer outside.Close()
	if err := outside.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	writes := make(chan error, 1)
	go func() {
		for offset := 0; offset < len(data); offset += fragmentSize {
			if offset != 0 {
				time.Sleep(2 * x.coalesce)
			}
			if _, err := outside.Write(data[offset : offset+fragmentSize]); err != nil {
				writes <- err
				return
			}
		}
		writes <- nil
	}()
	auth := appendFrame(nil, FrameAuth, x.secret)
	slot := new(uploadSlot)
	var batches int
	for read := 0; read < len(data); {
		slot.reset(auth, x.uploadSize, true)
		if err := slot.read(inside, x); err != nil {
			t.Fatal(err)
		}
		// These fragments fit in one DATA frame per batch.
		read += slot.body.size - len(auth) - HeaderSize
		batches++
	}
	if err := awaitValue(t, writes); err != nil {
		t.Fatal(err)
	}
	return batches
}

func TestUploadPrefetchCoalescesDuringACKAndPreservesFIN(t *testing.T) {
	for _, finBeforeACK := range []bool{true, false} {
		t.Run(strconv.FormatBool(finBeforeACK), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			requests := make(chan uploadRequest, 4)
			c := testUploadClient(t, requests)
			inside, outside := net.Pipe()
			defer inside.Close()
			defer outside.Close()
			if err := outside.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			local := &trackedUploadConn{Conn: inside, started: make(chan struct{}, 32), eof: make(chan struct{})}
			x := clientSession{
				id: "test", secret: make([]byte, secretSize), upFrameSize: defaultFrameSize,
				uploadSize: minUploadSize, coalesce: 250 * time.Millisecond,
			}
			if finBeforeACK {
				x.coalesce = 25 * time.Millisecond
			}
			done := make(chan error, 1)
			go func() { done <- c.upload(ctx, local, x) }()
			if _, err := outside.Write([]byte("first")); err != nil {
				t.Fatal(err)
			}
			first := awaitValue(t, requests)
			requireUploadFrames(t, first, 1, []byte("first"), false)

			data := bytePattern(6*701, 31)
			for offset := 0; offset < len(data); offset += 701 {
				if finBeforeACK && offset != 0 {
					// Each write is separated by more than the ordinary coalescing window.
					time.Sleep(2 * x.coalesce)
				}
				if _, err := outside.Write(data[offset : offset+701]); err != nil {
					t.Fatalf("write blocked while waiting for the first ACK: %v", err)
				}
			}
			if finBeforeACK {
				_ = outside.Close()
				awaitValue(t, local.eof)
			} else {
				// Two reads for the first batch and six writes into the spare.
				// Observe the next blocked Read before allowing ACK to wake it.
				for range 9 {
					awaitValue(t, local.started)
				}
			}
			select {
			case unexpected := <-requests:
				t.Fatalf("sequence %d started before ACK", unexpected.seq)
			default:
			}
			close(first.ack)

			var second uploadRequest
			select {
			case second = <-requests:
			case <-time.After(175 * time.Millisecond):
				t.Fatal("buffered batch didn't start promptly after ACK")
			}
			requireUploadFrames(t, second, 2, data, finBeforeACK)
			if !finBeforeACK {
				_ = outside.Close()
				awaitValue(t, local.eof)
			}
			close(second.ack)
			if !finBeforeACK {
				last := awaitValue(t, requests)
				requireUploadFrames(t, last, 3, nil, true)
				close(last.ack)
			}
			if err := awaitValue(t, done); err != nil || local.active.Load() != 0 {
				t.Fatalf("upload finished with %v and %d active reads", err, local.active.Load())
			}
			if len(requests) != 0 {
				t.Fatal("unexpected POST after FIN")
			}
			if finBeforeACK {
				if batches := countBatchesWithoutPrefetch(t, x, data, 701); batches < 4 {
					t.Fatalf("comparison read produced only %d batches without prefetch, want at least 4 versus 1", batches)
				}
			}
		})
	}
}

func TestUploadPrefetchStopsAtLimitAndJoinsReaderOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	requests := make(chan uploadRequest, 2)
	c := testUploadClient(t, requests)
	inside, outside := net.Pipe()
	defer inside.Close()
	defer outside.Close()
	local := &trackedUploadConn{Conn: inside, started: make(chan struct{}, 32), eof: make(chan struct{})}
	x := clientSession{
		id: "test", secret: make([]byte, secretSize), upFrameSize: defaultFrameSize,
		uploadSize: minUploadSize, coalesce: 2 * time.Millisecond,
	}
	done := make(chan error, 1)
	go func() { done <- c.upload(ctx, local, x) }()
	if _, err := outside.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	first := awaitValue(t, requests)
	prefetch := bytePattern(x.uploadSize-2*HeaderSize-secretSize, 73)
	if err := outside.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := outside.Write(prefetch); err != nil {
		t.Fatal(err)
	}
	if err := outside.SetWriteDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := outside.Write([]byte{2}); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write to full prefetch slot = %d, %v", n, err)
	}
	close(first.ack)
	second := awaitValue(t, requests)
	requireUploadFrames(t, second, 2, prefetch, false)

	// Let the next prefetch block on a local read while the second POST is in flight.
	waitUntil := time.NewTimer(time.Second)
	defer waitUntil.Stop()
	for local.active.Load() == 0 {
		select {
		case <-local.started:
		case <-waitUntil.C:
			t.Fatal("next prefetch never started")
		}
	}
	cancel()
	if err := awaitValue(t, done); !errors.Is(err, context.Canceled) || local.active.Load() != 0 {
		t.Fatalf("upload finished with %v and %d active reads", err, local.active.Load())
	}
}
