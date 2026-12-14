package httptun

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const cloudflareIPListURL = "https://api.cloudflare.com/client/v4/ips"

var cloudflareEdgeRanges = edgeRangeSource{fetch: func(ctx context.Context) ([]netip.Prefix, error) {
	return fetchEdgeRanges(ctx, cloudflareIPListURL)
}}

var fallbackEdgeRanges = []netip.Prefix{
	netip.MustParsePrefix("173.245.48.0/20"),
	netip.MustParsePrefix("103.21.244.0/22"),
	netip.MustParsePrefix("103.22.200.0/22"),
	netip.MustParsePrefix("103.31.4.0/22"),
	netip.MustParsePrefix("141.101.64.0/18"),
	netip.MustParsePrefix("108.162.192.0/18"),
	netip.MustParsePrefix("190.93.240.0/20"),
	netip.MustParsePrefix("188.114.96.0/20"),
	netip.MustParsePrefix("197.234.240.0/22"),
	netip.MustParsePrefix("198.41.128.0/17"),
	netip.MustParsePrefix("162.158.0.0/15"),
	netip.MustParsePrefix("104.16.0.0/13"),
	netip.MustParsePrefix("104.24.0.0/14"),
	netip.MustParsePrefix("172.64.0.0/13"),
	netip.MustParsePrefix("131.0.72.0/22"),
}

type edgeRangeSource struct {
	mu     sync.Mutex
	fetch  func(context.Context) ([]netip.Prefix, error)
	done   chan struct{}
	cancel context.CancelFunc
	users  int
	ranges []netip.Prefix
}

func (s *edgeRangeSource) get(ctx context.Context) []netip.Prefix {
	s.mu.Lock()
	if s.done == nil {
		s.done = make(chan struct{})
		var fetchCtx context.Context
		fetchCtx, s.cancel = context.WithTimeout(context.Background(), 5*time.Second)
		go func() {
			defer close(s.done)
			defer s.cancel()
			ranges, err := s.fetch(fetchCtx)
			if err != nil || len(ranges) == 0 {
				ranges = fallbackEdgeRanges
			}
			s.ranges = ranges
		}()
	}
	s.users++
	s.mu.Unlock()

	var ranges []netip.Prefix
	select {
	case <-s.done:
		ranges = s.ranges
	case <-ctx.Done():
	}

	s.mu.Lock()
	s.users--
	last := s.users == 0
	if last {
		s.cancel()
	}
	s.mu.Unlock()
	if last {
		<-s.done
	}
	return ranges
}

func fetchEdgeRanges(ctx context.Context, endpoint string) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	// Keep the process-wide fetch deadline on speculative net/http dials too.
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
		DialTLSContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			return (&tls.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	resp, err := tunnelHTTPClient(transport).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Cloudflare IP list status %d", resp.StatusCode)
	}
	const maxBody = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	var data struct {
		Success bool
		Result  struct {
			IPv4CIDRs []string `json:"ipv4_cidrs"`
		}
	}
	if len(body) > maxBody || json.Unmarshal(body, &data) != nil || !data.Success || len(data.Result.IPv4CIDRs) == 0 {
		return nil, fmt.Errorf("invalid Cloudflare IP list")
	}
	ranges := make([]netip.Prefix, 0, len(data.Result.IPv4CIDRs))
	for _, raw := range data.Result.IPv4CIDRs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("invalid Cloudflare IPv4 CIDR %q", raw)
		}
		ranges = append(ranges, prefix.Masked())
	}
	return ranges, nil
}

func sampleEdgeIP(prefix netip.Prefix, low bool) netip.Addr {
	base := prefix.Masked().Addr().As4()
	first := binary.BigEndian.Uint32(base[:])
	mask := uint32((uint64(1) << (32 - prefix.Bits())) - 1)
	if low {
		if prefix.Bits() <= 24 {
			first += rand.Uint32() & (mask &^ 255)
			mask = 255
		}
		start := max(1, int(first&255))
		end := min(8, int((first+mask)&255))
		if start > end {
			return netip.Addr{}
		}
		binary.BigEndian.PutUint32(base[:], (first&^255)|uint32(start+rand.IntN(end-start+1)))
	} else {
		binary.BigEndian.PutUint32(base[:], first+(rand.Uint32()&mask))
	}
	return netip.AddrFrom4(base)
}
