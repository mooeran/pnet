package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/p2p/protocol/ping"
)

type pathSamples [2][3]time.Duration

func (samples pathSamples) milliseconds() [][]float64 {
	out := make([][]float64, len(samples))
	for i, window := range samples {
		for _, sample := range window {
			if sample > 0 {
				out[i] = append(out[i], float64(sample)/float64(time.Millisecond))
			}
		}
	}
	return out
}

func qualifiesPath(baseline, candidate pathSamples) bool {
	for i := range baseline {
		b, c := baseline[i], candidate[i]
		slices.Sort(b[:])
		slices.Sort(c[:])
		if b[0] <= 0 || c[0] <= 0 || b[1]-c[1] < max(10*time.Millisecond, b[1]/5) ||
			c[2] > b[2]+10*time.Millisecond {
			return false
		}
	}
	return true
}

func pathPingEcho(s network.Stream) {
	scope := s.Scope()
	if scope.SetService(ping.ServiceName) != nil ||
		scope.ReserveMemory(ping.PingSize, network.ReservationPriorityAlways) != nil {
		_ = s.ResetWithError(network.StreamResourceLimitExceeded)
		return
	}
	defer scope.ReleaseMemory(ping.PingSize)
	_ = s.SetDeadline(time.Now().Add(5 * time.Second))
	var buf [ping.PingSize]byte
	for range 6 {
		if _, err := io.ReadFull(s, buf[:]); err != nil {
			return
		}
		if _, err := s.Write(buf[:]); err != nil {
			return
		}
	}
}

func (m *pathManager) openPathPing(ctx context.Context, conn network.Conn) (network.Stream, error) {
	if conn.Stat().Limited {
		ctx = network.WithAllowLimitedConn(ctx, "path measurement")
	}
	s, err := m.network.NewStreamOnConn(ctx, conn, ping.ID)
	if err != nil {
		return nil, err
	}
	if s.Conn() != conn {
		_ = s.Reset()
		return nil, pathFailure("identity_failed")
	}
	if err := s.Scope().SetService(ping.ServiceName); err != nil {
		_ = s.Reset()
		return nil, err
	}
	return s, nil
}

func pathPingSample(ctx context.Context, stream network.Stream) (time.Duration, error) {
	deadline := time.Now().Add(500 * time.Millisecond)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	if err := stream.SetDeadline(deadline); err != nil {
		_ = stream.Reset()
		return 0, err
	}
	var sent, reply [ping.PingSize]byte
	_, _ = rand.Read(sent[:])
	started := time.Now()
	if _, err := stream.Write(sent[:]); err != nil {
		_ = stream.Reset()
		return 0, err
	}
	if _, err := io.ReadFull(stream, reply[:]); err != nil {
		_ = stream.Reset()
		return 0, err
	}
	elapsed := time.Since(started)
	if !bytes.Equal(sent[:], reply[:]) {
		_ = stream.Reset()
		return 0, pathFailure("sample_failed")
	}
	return elapsed, nil
}

func (m *pathManager) singlePathPing(ctx context.Context, c network.Conn) error {
	s, err := m.openPathPing(ctx, c)
	if err != nil {
		return err
	}
	defer s.Close()
	stop := context.AfterFunc(ctx, func() { _ = s.Reset() })
	defer stop()
	if _, err := pathPingSample(ctx, s); err != nil {
		return err
	}
	// The receiver admits one measurement at a time. Its FIN confirms it
	// released that slot before the next comparison opens another stream.
	if err := s.CloseWrite(); err != nil {
		return err
	}
	var extra [1]byte
	n, err := s.Read(extra[:])
	if n == 0 && err == io.EOF {
		return nil
	}
	if err != nil && err != io.EOF {
		return err
	}
	return pathFailure("sample_failed")
}

func (m *pathManager) comparePaths(ctx context.Context, baseline, candidate network.Conn) (pathSamples, pathSamples, error) {
	b, c := make(chan pathMeasureResult, 1), make(chan pathMeasureResult, 1)
	start := make(chan struct{})
	if baseline != nil {
		go m.measurePath(ctx, baseline, start, b)
	}
	go m.measurePath(ctx, candidate, start, c)
	close(start)
	checked := <-c
	if baseline == nil {
		return pathSamples{}, checked.samples, checked.err
	}
	original := <-b
	if checked.err != nil {
		return original.samples, checked.samples, checked.err
	}
	if original.err != nil {
		return original.samples, checked.samples, pathFailure("sample_failed")
	}
	return original.samples, checked.samples, nil
}

type pathMeasureResult struct {
	samples pathSamples
	err     error
}

func (m *pathManager) measurePath(ctx context.Context, conn network.Conn, start <-chan struct{}, result chan<- pathMeasureResult) {
	var measured pathMeasureResult
	defer func() { result <- measured }()
	<-start
	s, err := m.openPathPing(ctx, conn)
	if err != nil {
		measured.err = err
		return
	}
	defer s.Close()
	stop := context.AfterFunc(ctx, func() { _ = s.Reset() })
	defer stop()
	for i := range measured.samples {
		if i > 0 {
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				measured.err = ctx.Err()
				return
			case <-timer.C:
			}
		}
		for j := range measured.samples[i] {
			measured.samples[i][j], err = pathPingSample(ctx, s)
			if err != nil {
				measured.err = err
				return
			}
		}
	}
}
