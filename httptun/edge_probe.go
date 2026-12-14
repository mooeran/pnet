package httptun

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

const (
	edgeProbeTimeout = 2 * time.Second
	edgeHeadTimeout  = 3 * time.Second
	edgeSlowTCP      = time.Second
)

type edgeProbeResult struct {
	ip             netip.Addr
	tcp, tls, head time.Duration
	tcpErr, tlsErr error
	headErr        error
	status         int
}

func (r edgeProbeResult) admitted() bool {
	return r.tcpErr == nil && r.tlsErr == nil && r.status == http.StatusMethodNotAllowed
}

func (r edgeProbeResult) score() time.Duration { return r.tcp + r.tls + r.head }

func (r edgeProbeResult) tcpTimeout() bool {
	var err net.Error
	return errors.As(r.tcpErr, &err) && err.Timeout()
}

func (r edgeProbeResult) admissionRejected() bool {
	var certErr *tls.CertificateVerificationError
	return errors.As(r.tlsErr, &certErr) || (r.status != 0 && r.status != http.StatusMethodNotAllowed)
}

func (e *edgePreference) probe(ctx context.Context, baseTLS *tls.Config, candidates []netip.Addr) []edgeProbeResult {
	_, port, _ := net.SplitHostPort(e.address)
	cfg := baseTLS.Clone()
	cfg.ServerName = e.host
	cfg.NextProtos = []string{"http/1.1"}

	results := make([]edgeProbeResult, len(candidates))
	conns := make([]*tls.Conn, len(candidates))
	var wg sync.WaitGroup
	for i, ip := range candidates {
		wg.Go(func() {
			result := &results[i]
			result.ip = ip
			start := time.Now()
			raw, err := (&net.Dialer{Timeout: edgeProbeTimeout}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
			result.tcp, result.tcpErr = time.Since(start), err
			if err != nil {
				return
			}
			conn := tls.Client(raw, cfg)
			handshakeCtx, cancel := context.WithTimeout(ctx, edgeProbeTimeout)
			defer cancel()
			start = time.Now()
			result.tlsErr = conn.HandshakeContext(handshakeCtx)
			result.tls = time.Since(start)
			if result.tlsErr != nil {
				_ = raw.Close()
				return
			}
			conns[i] = conn
		})
	}
	wg.Wait()

	for i, conn := range conns {
		if conn == nil {
			continue
		}
		wg.Go(func() {
			defer conn.NetConn().Close()
			headCtx, cancel := context.WithTimeout(ctx, edgeHeadTimeout)
			defer cancel()
			stop := watch(headCtx, func() { _ = conn.NetConn().Close() })
			defer stop()
			result := &results[i]
			result.status, result.head, result.headErr = probeEdgeOpen(headCtx, conn, e.openURL)
		})
	}
	wg.Wait()
	return results
}

func probeEdgeOpen(ctx context.Context, conn net.Conn, openURL string) (int, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, openURL, nil)
	if err != nil {
		return 0, 0, err
	}
	if err := req.Write(conn); err != nil {
		return 0, 0, err
	}
	start := time.Now()
	line, err := bufio.NewReader(conn).ReadSlice('\n')
	wait := time.Since(start)
	if err != nil {
		return 0, wait, err
	}
	version, rest, _ := bytes.Cut(line, []byte(" "))
	code, _, _ := bytes.Cut(bytes.TrimRight(rest, "\r\n"), []byte(" "))
	_, _, ok := http.ParseHTTPVersion(string(version))
	if !ok || len(code) != 3 {
		return 0, wait, errors.New("invalid edge HEAD status line")
	}
	status, err := strconv.Atoi(string(code))
	return status, wait, err
}
