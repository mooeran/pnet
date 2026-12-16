package httptun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

// uploadBuffer grows in chunks so allocating more space never duplicates an
// existing batch. Its total chunk capacity is bounded by the wire body limit.
type uploadBuffer struct {
	chunks  [][]byte
	pos     uploadPosition
	size    int
	payload int
}

type uploadPosition struct {
	chunk, offset int
}

func (b *uploadBuffer) reset() {
	b.pos = uploadPosition{}
	b.size = 0
	b.payload = 0
}

func (b *uploadBuffer) next(limit int) []byte {
	if b.pos.chunk < len(b.chunks) && b.pos.offset == len(b.chunks[b.pos.chunk]) {
		b.pos.chunk++
		b.pos.offset = 0
	}
	if b.pos.chunk == len(b.chunks) {
		size := 4096
		if b.pos.chunk != 0 {
			size = min(2*len(b.chunks[b.pos.chunk-1]), 64<<10)
		}
		b.chunks = append(b.chunks, make([]byte, min(size, limit-b.size)))
	}
	return b.chunks[b.pos.chunk][b.pos.offset:]
}

func (b *uploadBuffer) advance(n int) {
	b.size += n
	b.pos.offset += n
}

func (b *uploadBuffer) append(p []byte, limit int) {
	for len(p) != 0 {
		n := copy(b.next(limit), p)
		b.advance(n)
		p = p[n:]
	}
}

func (b *uploadBuffer) patch(pos uploadPosition, p []byte) {
	for len(p) != 0 {
		n := copy(b.chunks[pos.chunk][pos.offset:], p)
		p = p[n:]
		pos.chunk++
		pos.offset = 0
	}
}

type uploadBufferReader struct {
	chunks    [][]byte
	pos       uploadPosition
	remaining int
}

func (r *uploadBufferReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), r.remaining)], r.chunks[r.pos.chunk][r.pos.offset:])
	r.remaining -= n
	r.pos.offset += n
	if r.pos.offset == len(r.chunks[r.pos.chunk]) {
		r.pos.chunk++
		r.pos.offset = 0
	}
	return n, nil
}

// uploadSlot is owned by the reader until done closes. The sender can wake a
// read when ACK arrives and the slot already holds data.
type uploadSlot struct {
	body uploadBuffer
	fin  bool
	done chan struct{}

	mu        sync.Mutex
	sendReady bool
	hasData   bool
	flush     bool
	finished  bool
}

func (s *uploadSlot) reset(auth []byte, limit int, sendReady bool) {
	s.body.reset()
	s.body.append(auth, limit)
	s.fin = false
	s.done = make(chan struct{})
	s.sendReady = sendReady
	s.hasData = false
	s.flush = false
	s.finished = false
}

func (s *uploadSlot) ack(local net.Conn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sendReady = true
	if s.finished || !s.hasData {
		return nil
	}
	s.flush = true
	return local.SetReadDeadline(time.Now())
}

func (s *uploadSlot) read(local net.Conn, x clientSession) (err error) {
	var deadline time.Time
	var frameStart uploadPosition
	var header [HeaderSize]byte
	payload := 0
	defer func() {
		if payload != 0 {
			s.body.patch(frameStart, appendFrameHeader(header[:0], FrameData, payload))
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.finished = true
		if s.flush || !deadline.IsZero() {
			if clearErr := local.SetReadDeadline(time.Time{}); err == nil {
				err = clearErr
			}
		}
	}()

	for {
		s.mu.Lock()
		flush := s.flush || (!deadline.IsZero() && !time.Now().Before(deadline))
		s.mu.Unlock()
		pendingHeader := 0
		if payload == 0 {
			pendingHeader = HeaderSize
		}
		space := min(x.upFrameSize-payload, x.uploadSize-s.body.size-pendingHeader)
		if flush || space <= 0 {
			return nil
		}

		if payload == 0 {
			frameStart = s.body.pos
			s.body.append(header[:], x.uploadSize)
		}
		p := s.body.next(x.uploadSize)
		n, readErr := local.Read(p[:min(space, len(p))])
		if n == 0 && payload == 0 {
			s.body.pos = frameStart
			s.body.size -= HeaderSize
		}
		if n > 0 {
			payload += n
			s.body.payload += n
			s.body.advance(n)
			if payload == x.upFrameSize {
				s.body.patch(frameStart, appendFrameHeader(header[:0], FrameData, payload))
				payload = 0
			}
		}

		s.mu.Lock()
		s.hasData = s.hasData || n > 0
		if s.hasData && s.sendReady && !s.flush && deadline.IsZero() && readErr == nil {
			deadline = time.Now().Add(x.coalesce)
			err = local.SetReadDeadline(deadline)
		}
		flush = s.flush
		s.mu.Unlock()
		if err != nil {
			return err
		}
		switch {
		case readErr == io.EOF:
			s.fin = true
			return nil
		case readErr == nil:
		case (flush || !deadline.IsZero()) && errors.Is(readErr, os.ErrDeadlineExceeded):
			return nil
		default:
			return fmt.Errorf("read local upload: %w", readErr)
		}
	}
}

func (c *clientRequests) upload(parent context.Context, local net.Conn, x clientSession) (err error) {
	ctx, cancel := context.WithCancelCause(parent)
	stop := watch(ctx, func() { _ = local.Close() })
	tasks := make(chan *uploadSlot, 1)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for slot := range tasks {
			if err := slot.read(local, x); err != nil {
				c.observation.failure(ctx, "up_local_read", endLocal, ioReason(err))
				cancel(err)
			}
			close(slot.done)
			if ctx.Err() != nil {
				return
			}
		}
	}()
	defer func() {
		if err != nil {
			cancel(err)
			_ = local.Close()
		}
		close(tasks)
		<-readerDone
		stop()
		cancel(nil)
	}()

	auth := appendFrame(nil, FrameAuth, x.secret)
	current, spare := new(uploadSlot), new(uploadSlot)
	current.reset(auth, x.uploadSize, true)
	var fin [HeaderSize]byte
	finFrame := appendFrameHeader(fin[:0], FrameFIN, 0)
	tasks <- current
	for seq := uint64(1); ; seq++ {
		select {
		case <-current.done:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}

		finInBatch := current.fin && current.body.size+HeaderSize <= x.uploadSize
		if finInBatch {
			current.body.append(finFrame, x.uploadSize)
		}
		if !current.fin {
			spare.reset(auth, x.uploadSize, false)
			tasks <- spare
		}
		if err := c.sendUpload(ctx, x, seq, &current.body); err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			return err
		}
		if finInBatch {
			return nil
		}
		if current.fin {
			current.body.reset()
			current.body.append(auth, x.uploadSize)
			current.body.append(finFrame, x.uploadSize)
			return c.sendUpload(ctx, x, seq+1, &current.body)
		}
		if err := spare.ack(local); err != nil {
			c.observation.failure(ctx, "up_local_read", endLocal, ioReason(err))
			return err
		}
		current, spare = spare, current
	}
}

func (c *clientRequests) sendUpload(parent context.Context, x clientSession, seq uint64, body *uploadBuffer) error {
	ctx, cancel := context.WithTimeout(parent, c.cfg.RequestTimeout)
	defer cancel()
	ctx, trace := c.traceRequest(ctx)
	reader := &uploadBufferReader{chunks: body.chunks, remaining: body.size}
	started := time.Now()
	c.observation.upload()
	resp, err := c.postBody(ctx, "/up/"+x.id+"/"+strconv.FormatUint(seq, 10), "application/octet-stream", reader, body.size)
	route := c.response(trace, opUp, resp)
	if err != nil {
		c.observation.httpFailure(parent, "up_headers", err, route)
		return fmt.Errorf("upload request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		c.observation.failure(parent, "up_status", endHTTPStatus, "")
		return &sessionStatusError{"upload", resp.StatusCode}
	}
	ack, err := readFrame(resp.Body, 0, FrameACK)
	if err == nil {
		if binary.BigEndian.Uint64(ack.Payload) != seq {
			err = errInvalidFrame
		} else {
			err = bodyEndError(resp.Body)
		}
	}
	if err != nil {
		c.observation.httpFailure(parent, "up_ack", err, route)
		return fmt.Errorf("invalid upload ACK for sequence %d", seq)
	}
	c.observation.ack(body.payload, started)
	return nil
}
