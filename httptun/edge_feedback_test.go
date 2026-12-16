package httptun

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

var (
	feedbackPrimary = netip.MustParseAddr("127.0.0.1")
	feedbackBackup  = netip.MustParseAddr("127.0.0.2")
)

func feedbackSample(ip netip.Addr, proto tunnelProtocol, at time.Time, fault bool) sessionSnapshot {
	route := observedRoute{ip: ip, protocol: proto, source: "preferred"}
	cause := sessionCause{stage: "session", kind: endNormal, at: at, duringDown: true}
	if fault {
		cause.stage, cause.kind, cause.reason, cause.route = "down_frame", endTransport, "tcp_reset", route
		if proto == protocolHTTP3 {
			cause.reason = "quic_stateless_reset"
		}
	}
	return sessionSnapshot{
		route: route, cause: cause, ended: at, established: true, downExposure: 90 * time.Second,
		rotations: 1, rebound: 1,
	}
}

func seedFeedbackCohorts(f *edgeFeedback, proto tunnelProtocol, now time.Time, spaced bool) {
	for i := range 5 {
		at := now.Add(-time.Duration(i+4) * time.Minute)
		f.recordAt(feedbackSample(feedbackPrimary, proto, at, false), now)
		f.recordAt(feedbackSample(feedbackBackup, proto, at, false), now)
	}
	for i := range 3 {
		at := now.Add(-4 * time.Minute)
		if spaced {
			at = at.Add(time.Duration(i) * time.Minute)
		}
		f.recordAt(feedbackSample(feedbackPrimary, proto, at, true), now)
	}
}

func feedbackProbeFixture(f *edgeFeedback) (*edgePreference, []edgeProbeResult) {
	e := &edgePreference{
		feedback: f, current: edgeSelection{ip: feedbackPrimary, generation: 1},
		ranked:   []edgeResult{{feedbackPrimary, 50 * time.Millisecond}, {feedbackBackup, 55 * time.Millisecond}},
		cooldown: make(map[netip.Addr]time.Time),
	}
	probes := []edgeProbeResult{
		{ip: feedbackPrimary, tcp: 50 * time.Millisecond, status: http.StatusMethodNotAllowed},
		{ip: feedbackBackup, tcp: 55 * time.Millisecond, status: http.StatusMethodNotAllowed},
	}
	return e, probes
}

func passFeedbackRecheck(t *testing.T, e *edgePreference, probes []edgeProbeResult, proto tunnelProtocol, now time.Time) {
	t.Helper()
	f := e.feedback
	if action := f.review(e.current, e.ranked, probes, now.Add(-time.Minute), false); action.alternate.IsValid() ||
		f.pending.alternate != feedbackBackup {
		t.Fatalf("first probe changed selection or did not start recheck: %+v", action)
	}
	if action := f.review(e.current, e.ranked, probes, now.Add(-30*time.Second), false); action.alternate.IsValid() {
		t.Fatal("recheck acted using the original evidence")
	}
	f.recordAt(feedbackSample(feedbackPrimary, proto, now.Add(-10*time.Second), true), now)
	if action := f.review(e.current, e.ranked, probes, now, false); action.alternate != feedbackBackup {
		t.Fatalf("no proposal after recheck and new fault: %+v", action)
	}
}

func TestFeedbackModesAndCommonMode(t *testing.T) {
	now := time.Now()
	if newEdgeFeedback("", true, 1) != nil || newEdgeFeedback("off", true, 1) != nil {
		t.Fatal("off allocated feedback history")
	}
	for _, mode := range []string{"observe", "enforce", "shared"} {
		t.Run(mode, func(t *testing.T) {
			shared := mode == "shared"
			configured := mode
			if shared {
				configured = "enforce"
			}
			f := newEdgeFeedback(configured, !shared, 1)
			e, probes := feedbackProbeFixture(f)
			seedFeedbackCohorts(f, protocolHTTP2, now, true)
			if shared {
				f.review(e.current, e.ranked, probes, now, false)
				key := feedbackKey{feedbackPrimary, protocolHTTP2}
				totals := f.history[key].totals(now, time.Time{})
				if f.pending.alternate.IsValid() || totals.qualified != 0 || totals.transportFaults != 3 {
					t.Fatalf("shared policy or samples = %+v", totals)
				}
				return
			}
			base := e.current
			passFeedbackRecheck(t, e, probes, protocolHTTP2, now)
			selectEdge := func(proto tunnelProtocol) edgeSelection {
				dial := e.beginFeedbackDial(t.Context(), base, proto)
				if dial == nil {
					return base
				}
				if !e.finishFeedbackDial(dial, t.Context(), nil) {
					t.Fatal("eligible alternative became unusable")
				}
				return dial.selection
			}
			want := feedbackPrimary
			if mode == "enforce" {
				want = feedbackBackup
			}
			if got := selectEdge(protocolHTTP2); got.ip != want {
				t.Fatalf("business HTTP/2 selection = %v, want %v", got, want)
			}
			if e.current != base || selectEdge(protocolHTTP3) != base {
				t.Fatal("feedback changed the shared ranking or a different protocol")
			}
			e.cooldown[feedbackBackup] = now.Add(time.Minute)
			if got := selectEdge(protocolHTTP2); got != base {
				t.Fatal("ignored existing cooldown")
			}
			delete(e.cooldown, feedbackBackup)
			f.recordAt(feedbackSample(feedbackBackup, protocolHTTP3, now, true), now)
			if got := selectEdge(protocolHTTP2); got != base {
				t.Fatal("cross-address burst did not suspend feedback")
			}
			if action := f.review(base, e.ranked, probes, now.Add(5*time.Minute), true); action.alternate.IsValid() || f.action.alternate.IsValid() {
				t.Fatal("common probe conditions left an active action")
			}
			if action := f.review(base, e.ranked, probes, now.Add(14*time.Minute), false); action.alternate.IsValid() || f.pending.alternate.IsValid() {
				t.Fatal("old evidence was reused after hold-down")
			}
		})
	}
}

func TestFeedbackRequiresIndependentNormalizedFaults(t *testing.T) {
	now := time.Now()
	for _, test := range []struct {
		name   string
		spaced bool
		change func(*edgeFeedback, []edgeProbeResult)
	}{
		{"burst on one edge", false, nil},
		{"low normalized failure rate", true, func(f *edgeFeedback, _ []edgeProbeResult) {
			for range 40 {
				f.recordAt(feedbackSample(feedbackPrimary, protocolHTTP3, now.Add(-time.Minute), false), now)
			}
		}},
		{"unverified backup", true, func(_ *edgeFeedback, probes []edgeProbeResult) {
			probes[1].status = http.StatusBadGateway
		}},
		{"no same-protocol control", true, func(f *edgeFeedback, _ []edgeProbeResult) {
			delete(f.history, feedbackKey{feedbackBackup, protocolHTTP3})
			for range 5 {
				f.recordAt(feedbackSample(feedbackBackup, protocolHTTP2, now.Add(-time.Minute), false), now)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newEdgeFeedback("enforce", true, 1)
			e, probes := feedbackProbeFixture(f)
			seedFeedbackCohorts(f, protocolHTTP3, now, test.spaced)
			if test.change != nil {
				test.change(f, probes)
			}
			if action := f.review(e.current, e.ranked, probes, now, false); action.alternate.IsValid() || f.pending.alternate.IsValid() {
				t.Fatalf("ineligible evidence triggered a recheck: %+v", f.pending)
			}
		})
	}
}

func TestFeedbackRejectsBackupWithShortTransportFaults(t *testing.T) {
	now := time.Now()
	for _, mode := range []string{"observe", "enforce"} {
		for _, phase := range []string{"initial review", "recheck", "application"} {
			if mode == "observe" && phase == "application" {
				continue
			}
			t.Run(mode+"/"+phase, func(t *testing.T) {
				f := newEdgeFeedback(mode, true, 1)
				e, probes := feedbackProbeFixture(f)
				seedFeedbackCohorts(f, protocolHTTP2, now, true)
				var dial *feedbackDial
				switch phase {
				case "recheck":
					f.review(e.current, e.ranked, probes, now.Add(-time.Minute), false)
					if !f.pending.alternate.IsValid() {
						t.Fatal("healthy backup did not pass initial review")
					}
					f.recordAt(feedbackSample(feedbackPrimary, protocolHTTP2, now.Add(-10*time.Second), true), now)
				case "application":
					passFeedbackRecheck(t, e, probes, protocolHTTP2, now)
					dial = e.beginFeedbackDial(t.Context(), e.current, protocolHTTP2)
					if dial == nil {
						t.Fatal("healthy backup was unavailable before short faults arrived")
					}
				}
				for i := range 20 {
					x := feedbackSample(feedbackBackup, protocolHTTP2, now.Add(-4*time.Minute+time.Duration(i)*time.Second), true)
					x.downExposure = 10 * time.Second
					f.recordAt(x, now)
				}
				h := f.history[feedbackKey{feedbackBackup, protocolHTTP2}]
				totals := h.totals(now, time.Time{})
				if totals.qualified != 5 || totals.qualifiedFaults != 0 || totals.transportFaults != 20 ||
					f.commonLocked(now) || h.healthy(now) {
					t.Fatalf("short failures did not veto a long-flow-only healthy backup: %+v", totals)
				}
				if dial != nil {
					if e.finishFeedbackDial(dial, t.Context(), nil) || e.beginFeedbackDial(t.Context(), e.current, protocolHTTP2) != nil {
						t.Fatal("short faults found during the dial did not veto application")
					}
				} else if action := f.review(e.current, e.ranked, probes, now, false); action.alternate.IsValid() || f.pending.alternate.IsValid() {
					t.Fatal("short faults did not veto the review")
				}
			})
		}
	}
}

func TestFeedbackBackupVetoIgnoresUntrustedAndExpiredFaults(t *testing.T) {
	now := time.Now()
	f := newEdgeFeedback("enforce", true, 1)
	e, probes := feedbackProbeFixture(f)
	seedFeedbackCohorts(f, protocolHTTP2, now, true)
	for _, change := range []func(*sessionSnapshot){
		func(v *sessionSnapshot) { v.cause.kind = endActiveClose },
		func(v *sessionSnapshot) { v.cause.kind = endCanceled },
		func(v *sessionSnapshot) { v.cause.kind = endTarget },
		func(v *sessionSnapshot) { v.localWritePending = true },
		func(v *sessionSnapshot) { v.cause.duringDown = false },
		func(v *sessionSnapshot) { v.established = false },
	} {
		x := feedbackSample(feedbackBackup, protocolHTTP2, now.Add(-90*time.Second), true)
		x.downExposure = 10 * time.Second
		change(&x)
		f.recordAt(x, now)
	}
	// Neither a different protocol nor an expired fault vetoes this protocol.
	f.recordAt(feedbackSample(feedbackBackup, protocolHTTP3, now.Add(-4*time.Minute), true), now)
	f.recordAt(feedbackSample(feedbackBackup, protocolHTTP2, now.Add(-feedbackWindow), true), now)
	passFeedbackRecheck(t, e, probes, protocolHTTP2, now)
	dial := e.beginFeedbackDial(t.Context(), e.current, protocolHTTP2)
	if dial == nil || !e.finishFeedbackDial(dial, t.Context(), nil) {
		t.Fatal("untrusted, expired, or wrong-protocol faults vetoed a healthy backup")
	}

	// Health uses the exact fault time, including the oldest partial bucket.
	x := feedbackSample(feedbackBackup, protocolHTTP2, now.Add(-feedbackWindow+time.Second), true)
	x.downExposure = 10 * time.Second
	f.recordAt(x, now)
	h := f.history[feedbackKey{feedbackBackup, protocolHTTP2}]
	if h.healthy(now) || !h.healthy(now.Add(time.Second)) {
		t.Fatal("backup veto did not expire at the rolling window boundary")
	}
}

func TestFeedbackExcludesAmbiguousAndUnattributedFaults(t *testing.T) {
	f := newEdgeFeedback("enforce", true, 1)
	now := time.Now()
	key := feedbackKey{feedbackPrimary, protocolHTTP2}
	for _, c := range []struct {
		kind          endKind
		stage, reason string
	}{
		{endLocal, "up_local_read", "tcp_reset"},
		{endTarget, "open_target_dial", "tcp_reset"},
		{endActiveClose, "close_request", ""},
		{endStopped, "session", ""},
		{endTimeout, "down_watchdog", "no_complete_frame"},
		{endHTTPStatus, "down_status", ""},
		{endProtocol, "down_frame", "invalid_frame"},
		{endGoAway, "down_frame", "h2_no_error"},
		{endConnClosing, "h2_connection", ""},
		{endTransport, "down_frame", "unexpected_eof"},
		{endTransport, "down_frame", "h2_stream_error"},
		{endTransport, "up_ack", "tcp_reset"},
	} {
		x := feedbackSample(key.ip, key.protocol, now, true)
		x.cause.kind, x.cause.stage, x.cause.reason = c.kind, c.stage, c.reason
		x.status[opDown] = http.StatusBadGateway
		f.recordAt(x, now)
	}
	for _, change := range []func(*sessionSnapshot){
		func(v *sessionSnapshot) { v.cause.route.ip = feedbackBackup },
		func(v *sessionSnapshot) { v.cause.route.protocol = protocolHTTP3 },
		func(v *sessionSnapshot) { v.routeMixed = true },
		func(v *sessionSnapshot) { v.routeUnseen = true },
		func(v *sessionSnapshot) { v.cause.at = now.Add(-feedbackWindow) },
		func(v *sessionSnapshot) { v.ended = now.Add(-feedbackWindow) },
		func(v *sessionSnapshot) { v.ended = now.Add(time.Second) },
	} {
		x := feedbackSample(key.ip, key.protocol, now, true)
		change(&x)
		f.recordAt(x, now)
	}
	totals := f.history[key].totals(now, time.Time{})
	if totals.qualified != 0 || totals.transportFaults != 0 || totals.sessions != 15 || totals.long != 15 {
		t.Fatalf("ineligible failures poisoned feedback: %+v", totals)
	}
	x := feedbackSample(key.ip, key.protocol, now, true)
	x.downExposure = time.Second
	f.recordAt(x, now)
	if got := f.history[key].totals(now, time.Time{}); got.qualified != 0 || got.transportFaults != 1 {
		t.Fatalf("short fault was not observed or affected policy: %+v", got)
	}
	x = feedbackSample(key.ip, key.protocol, now, true)
	x.localWritePending = true
	f.recordAt(x, now)
	if got := f.history[key].totals(now, time.Time{}); got.qualified != 0 || got.transportFaults != 2 {
		t.Fatalf("local backpressure affected policy: %+v", got)
	}
}

func TestFeedbackBoundedAfterConcurrentSessionsAndExpiry(t *testing.T) {
	f := newEdgeFeedback("observe", true, 1)
	now := time.Now().Truncate(time.Minute)
	key := feedbackKey{feedbackPrimary, protocolHTTP3}
	var wg sync.WaitGroup
	for range 128 {
		wg.Go(func() { f.recordAt(feedbackSample(key.ip, key.protocol, now, false), now) })
	}
	wg.Wait()
	if got := f.history[key].totals(now, time.Time{}); got.sessions != 128 || got.rotations != 128 || got.qualified != 128 {
		t.Fatalf("concurrent totals = %+v", got)
	}
	for i := range feedbackMaxRoutes + 10 {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		at := now.Add(time.Duration(i+1) * time.Second)
		f.recordAt(feedbackSample(ip, protocolHTTP3, at, false), at)
	}
	if len(f.history) != feedbackMaxRoutes || f.history[key] != nil {
		t.Fatal("route history did not evict its oldest entry")
	}
	later := now.Add(feedbackWindow + 2*time.Minute)
	f.recordAt(feedbackSample(key.ip, key.protocol, later, true), later)
	if len(f.history) != 1 || f.history[key].totals(later, time.Time{}).sessions != 1 {
		t.Fatal("expired sessions were retained or counted")
	}
}

func TestClassifyExplicitTransportFaultTypes(t *testing.T) {
	for _, tc := range []struct {
		err   error
		proto tunnelProtocol
		hard  bool
	}{
		{fmt.Errorf("opaque address: %w", syscall.ECONNRESET), protocolHTTP2, true},
		{syscall.ECONNRESET, protocolHTTP3, false},
		{&quic.StatelessResetError{}, protocolHTTP3, true},
		{&quic.TransportError{Remote: true, ErrorCode: quic.InternalError}, protocolHTTP3, true},
		{&quic.TransportError{Remote: true, ErrorCode: quic.NoError}, protocolHTTP3, false},
		{&quic.TransportError{ErrorCode: quic.InternalError}, protocolHTTP3, false},
		{http2.StreamError{Code: http2.ErrCodeInternal, Cause: syscall.ECONNRESET}, protocolHTTP2, false},
		{io.ErrUnexpectedEOF, protocolHTTP1, false},
	} {
		kind, reason := classifyHTTPError(tc.err)
		key := feedbackKey{feedbackPrimary, tc.proto}
		cause := sessionCause{stage: "down_frame", kind: kind, reason: reason, route: observedRoute{ip: key.ip, protocol: key.protocol}}
		if got := confirmedTransportFault(cause, key); got != tc.hard {
			t.Fatalf("%T on %v classified as %v, %q, hard=%v", tc.err, tc.proto, kind, reason, got)
		}
	}
}

func TestFeedbackDialCancellationAndFailure(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		cancelOwner bool
		retry       bool
	}{
		{"canceled dial", fmt.Errorf("handshake: %w", context.Canceled), false, true},
		{"service stopped", net.ErrClosed, true, true},
		{"dial deadline", context.DeadlineExceeded, false, false},
		{"connection refused", syscall.ECONNREFUSED, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			f := newEdgeFeedback("enforce", true, 1)
			e, probes := feedbackProbeFixture(f)
			seedFeedbackCohorts(f, protocolHTTP2, now, true)
			passFeedbackRecheck(t, e, probes, protocolHTTP2, now)
			base, hold := e.current, f.evidenceAfter
			owner, cancel := context.WithCancel(t.Context())
			defer cancel()
			dial := e.beginFeedbackDial(owner, base, protocolHTTP2)
			if dial == nil {
				t.Fatal("initial dial was not admitted")
			}
			if tc.cancelOwner {
				cancel()
			}
			if e.finishFeedbackDial(dial, owner, tc.err) {
				t.Fatal("failed or canceled dial replaced the working connection")
			}
			next := e.beginFeedbackDial(t.Context(), base, protocolHTTP2)
			if (next != nil) != tc.retry || e.current != base || len(e.cooldown) != 0 || f.evidenceAfter != hold {
				t.Fatalf("retry=%v, base=%v, cooldown=%v, hold=%v", next != nil, e.current, e.cooldown, f.evidenceAfter)
			}
			if next != nil {
				e.finishFeedbackDial(next, t.Context(), nil)
			}
		})
	}
}

func TestStaleFeedbackDialResultLeavesNewActionAlone(t *testing.T) {
	now := time.Now()
	f := newEdgeFeedback("enforce", true, 1)
	e, probes := feedbackProbeFixture(f)
	seedFeedbackCohorts(f, protocolHTTP2, now, true)
	passFeedbackRecheck(t, e, probes, protocolHTTP2, now)
	old := e.beginFeedbackDial(t.Context(), e.current, protocolHTTP2)
	if old == nil {
		t.Fatal("initial dial was not admitted")
	}
	replacement := f.action
	f.review(e.current, e.ranked, probes, now, true)
	if f.inFlight != nil {
		t.Fatal("withdrawn action retained its dial slot")
	}

	// Simulate the next approved action after a common-mode withdrawal.
	seedFeedbackCohorts(f, protocolHTTP3, now, true)
	replacement.protocol = protocolHTTP3
	f.action = replacement
	next := e.beginFeedbackDial(t.Context(), e.current, protocolHTTP3)
	if next == nil {
		t.Fatal("new action did not admit a dial")
	}
	if e.finishFeedbackDial(old, t.Context(), syscall.ECONNREFUSED) ||
		f.action != replacement || f.inFlight != next {
		t.Fatal("late result changed a new action or released its dial slot")
	}
	if !e.finishFeedbackDial(next, t.Context(), nil) {
		t.Fatal("new action could not complete")
	}

	expiring := e.beginFeedbackDial(t.Context(), e.current, protocolHTTP3)
	if expiring == nil {
		t.Fatal("could not start expiring dial")
	}
	f.action.at = now.Add(-edgeCooldown)
	expired := f.action
	if e.finishFeedbackDial(expiring, t.Context(), syscall.ECONNREFUSED) || f.action != expired || f.inFlight != nil {
		t.Fatal("expired result changed its action or retained a dial slot")
	}
}

func TestTCPFeedbackOnlyRedirectsNewSessionsWithMatchingALPN(t *testing.T) {
	for _, tc := range []struct {
		mode   string
		altH2  bool
		wanted int
	}{{"observe", false, http.StatusUnauthorized}, {"enforce", false, http.StatusForbidden}, {"enforce", true, http.StatusUnauthorized}} {
		t.Run(fmt.Sprintf("%s/altH2=%v", tc.mode, tc.altH2), func(t *testing.T) {
			cert, root := edgeCertificate(t, edgeTestHost)
			serveStatus := func(code int) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }
			}
			first := edgeTestServer(t, feedbackPrimary.String(), "0", &tls.Config{Certificates: []tls.Certificate{cert}},
				serveStatus(http.StatusUnauthorized))
			serverURL, port := edgeTestURL(first)
			alt := httptest.NewUnstartedServer(serveStatus(http.StatusForbidden))
			_ = alt.Listener.Close()
			var err error
			alt.Listener, err = net.Listen("tcp4", net.JoinHostPort(feedbackBackup.String(), port))
			if err != nil {
				t.Fatal(err)
			}
			alt.TLS, alt.EnableHTTP2 = &tls.Config{Certificates: []tls.Certificate{cert}}, tc.altH2
			alt.StartTLS()
			t.Cleanup(alt.Close)

			off := false
			c, err := NewClient(ClientConfig{
				Listen: "127.0.0.1:0", ServerURL: serverURL, Target: "target", TunnelPath: "/tun",
				EnableHTTP3: &off, EdgePrefer: true, EdgeFeedback: tc.mode, DialTimeout: time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(c.Close)
			a := c.httpClient.Transport.(*adaptiveHTTPTransport)
			roots := x509.NewCertPool()
			roots.AddCert(root)
			a.base.TLSClientConfig.RootCAs = roots
			var alternateDials atomic.Int64
			dialTCP := a.base.DialContext
			a.base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, _ := net.SplitHostPort(addr)
				if host == feedbackBackup.String() {
					alternateDials.Add(1)
				}
				return dialTCP(ctx, network, addr)
			}

			now := time.Now()
			e, probes := feedbackProbeFixture(a.feedback)
			a.edge.current, a.edge.ranked = e.current, e.ranked
			seedFeedbackCohorts(a.feedback, protocolHTTP1, now, true)
			request := func(client *http.Client, want int) {
				t.Helper()
				resp, err := client.Post(c.endpoint("/open"), "application/json", http.NoBody)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != want || resp.ProtoMajor != 1 {
					t.Fatalf("got status %d on %s, want %d on HTTP/1", resp.StatusCode, resp.Proto, want)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			old, closeOld, err := a.newSessionClient(ctx, cancel, c.cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer closeOld()
			request(old, http.StatusUnauthorized)
			passFeedbackRecheck(t, a.edge, probes, protocolHTTP1, now)
			for range 2 {
				newCtx, cancelNew := context.WithCancel(ctx)
				defer cancelNew()
				next, closeNext, err := a.newSessionClient(newCtx, cancelNew, c.cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer closeNext()
				request(next, tc.wanted)
			}
			request(old, http.StatusUnauthorized)
			var wantDials int64
			if tc.mode == "enforce" {
				wantDials = 2
				if tc.altH2 {
					wantDials = 1
				}
			}
			if dials := alternateDials.Load(); dials != wantDials {
				t.Fatalf("alternative dial count = %d, want %d", dials, wantDials)
			}
		})
	}
}

func TestTCPFeedbackUnreachableBackupDoesNotDelayOtherSessions(t *testing.T) {
	cert, root := edgeCertificate(t, edgeTestHost)
	primary := edgeTestServer(t, feedbackPrimary.String(), "0", &tls.Config{Certificates: []tls.Certificate{cert}},
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	serverURL, _ := edgeTestURL(primary)
	off := false
	c, err := NewClient(ClientConfig{
		Listen: "127.0.0.1:0", ServerURL: serverURL, Target: "target", TunnelPath: "/tun",
		EnableHTTP3: &off, EdgePrefer: true, EdgeFeedback: "enforce", DialTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	a := c.httpClient.Transport.(*adaptiveHTTPTransport)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	a.base.TLSClientConfig.RootCAs = roots
	entered, release := make(chan struct{}), make(chan struct{})
	signal := sync.OnceFunc(func() { close(entered) })
	unblock := sync.OnceFunc(func() { close(release) })
	var attempts atomic.Int64
	dialTCP := a.base.DialContext
	a.base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host != feedbackBackup.String() {
			return dialTCP(ctx, network, addr)
		}
		attempts.Add(1)
		signal()
		select {
		case <-release:
			return nil, syscall.ECONNREFUSED
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	now := time.Now()
	e, probes := feedbackProbeFixture(a.feedback)
	a.edge.current, a.edge.ranked = e.current, e.ranked
	seedFeedbackCohorts(a.feedback, protocolHTTP1, now, true)
	passFeedbackRecheck(t, a.edge, probes, protocolHTTP1, now)

	open := func() error {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		client, closeConn, err := a.newSessionClient(ctx, cancel, c.cfg)
		if err != nil {
			return err
		}
		defer closeConn()
		resp, err := client.Post(c.endpoint("/open"), "application/json", http.NoBody)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			return fmt.Errorf("primary response status = %d", resp.StatusCode)
		}
		return nil
	}

	const concurrent = 8
	var wg sync.WaitGroup
	defer wg.Wait()
	defer unblock()
	first := make(chan error, 1)
	wg.Go(func() { first <- open() })
	awaitValue(t, entered)
	others := make(chan error, concurrent)
	for range concurrent {
		wg.Go(func() { others <- open() })
	}
	for range concurrent {
		if err := awaitValue(t, others); err != nil {
			t.Fatal(err)
		}
	}
	unblock()
	if err := awaitValue(t, first); err != nil {
		t.Fatal(err)
	}
	if err := open(); err != nil {
		t.Fatal(err)
	}
	if got := attempts.Load(); got != 1 || a.edge.selection() != e.current || len(a.edge.cooldown) != 0 {
		t.Fatalf("alternate attempts=%d, selection=%v, cooldown=%v", got, a.edge.selection(), a.edge.cooldown)
	}
}

func TestHTTP3FeedbackKeepsQUICWhenAlternativeFails(t *testing.T) {
	for _, altUp := range []bool{true, false} {
		t.Run(fmt.Sprintf("altUp=%v", altUp), func(t *testing.T) {
			cert, root := edgeCertificate(t, edgeTestHost)
			serve := func(ip netip.Addr, port string, status int) string {
				t.Helper()
				socket, err := net.ListenPacket("udp4", net.JoinHostPort(ip.String(), port))
				if err != nil {
					t.Fatal(err)
				}
				s := &http3.Server{
					TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
					Handler:   http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }),
				}
				t.Cleanup(func() { _ = s.Close(); _ = socket.Close() })
				go func() { _ = s.Serve(socket) }()
				_, port, _ = net.SplitHostPort(socket.LocalAddr().String())
				return port
			}
			port := serve(feedbackPrimary, "0", http.StatusUnauthorized)
			wantStatus, wantIP := http.StatusUnauthorized, feedbackPrimary
			if altUp {
				serve(feedbackBackup, port, http.StatusForbidden)
				wantStatus, wantIP = http.StatusForbidden, feedbackBackup
			}
			c, err := NewClient(ClientConfig{
				Listen: "127.0.0.1:0", ServerURL: "https://" + net.JoinHostPort(edgeTestHost, port),
				TunnelPath: "/tun", Target: "target", EdgePrefer: true, EdgeFeedback: "enforce", DialTimeout: 600 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(c.Close)
			a := c.httpClient.Transport.(*adaptiveHTTPTransport)
			roots := x509.NewCertPool()
			roots.AddCert(root)
			a.h3.(*http3.Transport).TLSClientConfig = &tls.Config{RootCAs: roots}
			a.useH3 = true
			now := time.Now()
			e, probes := feedbackProbeFixture(a.feedback)
			a.edge.current, a.edge.ranked = e.current, e.ranked
			seedFeedbackCohorts(a.feedback, protocolHTTP3, now, true)
			passFeedbackRecheck(t, a.edge, probes, protocolHTTP3, now)

			for range 2 {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				observation := c.reporter.begin()
				ctx = context.WithValue(ctx, observationKey{}, observation)
				client, closeConn, err := a.newSessionClient(ctx, cancel, c.cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer closeConn()
				resp, err := client.Post(c.endpoint("/open"), "application/json", http.NoBody)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if route := observation.socketRoute(); route.ip != wantIP || route.source != "preferred" ||
					resp.StatusCode != wantStatus || resp.ProtoMajor != 3 {
					t.Fatalf("HTTP/3 used %v, response = %v %d", route, resp.Proto, resp.StatusCode)
				}
				if got := a.feedback.action.alternate.IsValid(); got != altUp {
					t.Fatalf("action active after handshake = %v, alternate available = %v", got, altUp)
				}
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if !a.useH3 || !a.h3RetryAt.IsZero() {
				t.Fatal("QUIC alternative affected adaptive protocol selection")
			}
		})
	}
}
