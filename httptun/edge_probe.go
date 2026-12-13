package httptun

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

const edgeProbeTimeout = 2 * time.Second

func (e *edgePreference) probe(ctx context.Context, baseTLS *tls.Config, candidates []netip.Addr, current netip.Addr) []edgeResult {
	_, port, _ := net.SplitHostPort(e.address)
	cfg := baseTLS.Clone()
	cfg.ServerName = e.host
	cfg.NextProtos = []string{"http/1.1"}

	tlsResults := runEdgeProbes(ctx, candidates, 12, func(ctx context.Context, ip netip.Addr) time.Duration {
		start := time.Now()
		conn, err := (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err != nil {
			return 0
		}
		rtt := time.Since(start)
		_ = conn.(*tls.Conn).NetConn().Close()
		return rtt
	})
	finalists := make([]netip.Addr, 0, 5)
	for _, result := range tlsResults[:min(4, len(tlsResults))] {
		finalists = append(finalists, result.ip)
	}
	if current.IsValid() && !slices.Contains(finalists, current) {
		finalists = append(finalists, current)
	}
	return runEdgeProbes(ctx, finalists, 2, func(ctx context.Context, ip netip.Addr) time.Duration {
		return probeEdgeOpen(ctx, net.JoinHostPort(ip.String(), port), e.openURL, cfg)
	})
}

func runEdgeProbes(ctx context.Context, ips []netip.Addr, concurrency int, probe func(context.Context, netip.Addr) time.Duration) []edgeResult {
	results := make([]edgeResult, len(ips))
	var wg sync.WaitGroup
	for worker := range min(concurrency, len(ips)) {
		wg.Go(func() {
			for i := worker; i < len(ips) && ctx.Err() == nil; i += concurrency {
				probeCtx, cancel := context.WithTimeout(ctx, edgeProbeTimeout)
				rtt := probe(probeCtx, ips[i])
				cancel()
				if rtt > 0 {
					results[i] = edgeResult{ip: ips[i], rtt: rtt}
				}
			}
		})
	}
	wg.Wait()
	results = slices.DeleteFunc(results, func(result edgeResult) bool { return !result.ip.IsValid() })
	slices.SortStableFunc(results, func(a, b edgeResult) int { return cmp.Compare(a.rtt, b.rtt) })
	return results
}

func probeEdgeOpen(ctx context.Context, addr, openURL string, cfg *tls.Config) time.Duration {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, openURL, nil)
	if err != nil {
		return 0
	}
	start := time.Now()
	conn, err := (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0
	}
	raw := conn.(*tls.Conn).NetConn()
	defer raw.Close()
	stop := watch(ctx, func() { _ = raw.Close() })
	defer stop()
	if err := req.Write(conn); err != nil {
		return 0
	}
	line, err := bufio.NewReader(conn).ReadSlice('\n')
	rtt := time.Since(start)
	if err != nil {
		return 0
	}
	version, rest, _ := bytes.Cut(line, []byte(" "))
	code, _, _ := bytes.Cut(bytes.TrimRight(rest, "\r\n"), []byte(" "))
	_, _, ok := http.ParseHTTPVersion(string(version))
	if !ok || string(code) != strconv.Itoa(http.StatusMethodNotAllowed) {
		return 0
	}
	return rtt
}
