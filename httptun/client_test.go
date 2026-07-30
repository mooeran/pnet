package httptun

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/proxy"
)

func TestNewClientCloudflareFriendlyDefaults(t *testing.T) {
	client, err := NewClient(ClientConfig{
		Listen:     "127.0.0.1:0",
		ServerURL:  "https://tunnel.example.com",
		TunnelPath: "/tunnel",
		Target:     "127.0.0.1:22",
	})
	if err != nil {
		t.Fatalf("NewClient() error: %v", err)
	}
	if client.cfg.DialTimeout != 8*time.Second {
		t.Fatalf("DialTimeout = %v, want 8s", client.cfg.DialTimeout)
	}
	if client.cfg.PacketPollInterval != 100*time.Millisecond {
		t.Fatalf("PacketPollInterval = %v, want 100ms", client.cfg.PacketPollInterval)
	}
	if client.cfg.PacketPollMaxInterval != time.Second {
		t.Fatalf("PacketPollMaxInterval = %v, want 1s", client.cfg.PacketPollMaxInterval)
	}
	if client.cfg.Mode != "auto" {
		t.Fatalf("Mode = %q, want auto", client.cfg.Mode)
	}
}

func TestNewClientRejectsSensitiveOrAmbiguousServerURL(t *testing.T) {
	for _, serverURL := range []string{
		"https://user:password@example.com",
		"https://example.com?token=secret",
		"https://example.com/#fragment",
		"ftp://example.com",
	} {
		_, err := NewClient(ClientConfig{
			Listen:     "127.0.0.1:0",
			ServerURL:  serverURL,
			TunnelPath: "/tunnel",
			Target:     "127.0.0.1:22",
		})
		if err == nil {
			t.Fatalf("expected server URL %q to be rejected", serverURL)
		}
	}
}

func TestHTTPStatusErrorDoesNotExposeResponseBody(t *testing.T) {
	err := (&httpStatusError{Op: "open session", StatusCode: http.StatusForbidden, Body: "upstream-secret"}).Error()
	if strings.Contains(err, "upstream-secret") || err != "open session failed: status=403" {
		t.Fatalf("unexpected status error: %q", err)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestClientDisablesHTTP2ForHTTPS(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 {
			t.Errorf("expected HTTP/1.x request, got %s", r.Proto)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	disableHTTP3 := false
	client, err := NewClient(ClientConfig{
		Listen:      "127.0.0.1:0",
		ServerURL:   ts.URL,
		TunnelPath:  "/_tunnel/test",
		Target:      "127.0.0.1:1",
		EnableHTTP3: &disableHTTP3,
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	transport := client.httpClient.Transport.(*http.Transport)
	transport.TLSClientConfig = ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone()

	resp, err := client.httpClient.Get(ts.URL)
	if err != nil {
		t.Fatalf("HTTPS request: %v", err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 1 {
		t.Fatalf("expected HTTP/1.x response, got %s", resp.Proto)
	}
}

func TestClientHTTP3DefaultsEnabled(t *testing.T) {
	base := ClientConfig{
		Listen:     "127.0.0.1:0",
		ServerURL:  "https://example.com",
		TunnelPath: "/_tunnel/test",
		Target:     "127.0.0.1:1",
	}
	client, err := NewClient(base)
	if err != nil {
		t.Fatalf("new default client: %v", err)
	}
	if _, ok := client.httpClient.Transport.(*adaptiveHTTPTransport); !ok {
		t.Fatal("HTTP/3 should be enabled by default")
	}

	disableHTTP3 := false
	base.EnableHTTP3 = &disableHTTP3
	client, err = NewClient(base)
	if err != nil {
		t.Fatalf("new HTTP/1.1-only client: %v", err)
	}
	if _, ok := client.httpClient.Transport.(*adaptiveHTTPTransport); ok {
		t.Fatal("expected HTTP/3 disabled explicitly")
	}

	enableHTTP3 := true
	base.EnableHTTP3 = &enableHTTP3
	base.Socks5Proxy = "127.0.0.1:1080"
	client, err = NewClient(base)
	if err != nil {
		t.Fatalf("new proxied HTTP/3 client: %v", err)
	}
	if _, ok := client.httpClient.Transport.(*adaptiveHTTPTransport); ok {
		t.Fatal("HTTP/3 must stay disabled when SOCKS5 is configured")
	}
}

func TestAdaptiveHTTPTransportUsesHTTP3AfterProbe(t *testing.T) {
	var h3Calls int
	transport := &adaptiveHTTPTransport{
		h1: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("unexpected HTTP/1.1 request")
			return nil, nil
		}),
		h3: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			h3Calls++
			if h3Calls == 1 && req.Method != http.MethodHead {
				t.Fatalf("expected HTTP/3 probe, got %s", req.Method)
			}
			return &http.Response{
				StatusCode: http.StatusNoContent,
				ProtoMajor: 3,
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
		probeTimeout: time.Second,
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/tunnel", nil)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	_ = resp.Body.Close()
	if h3Calls != 2 || resp.ProtoMajor != 3 {
		t.Fatalf("expected HTTP/3 probe and request, calls=%d proto=%s", h3Calls, resp.Proto)
	}
}

func TestAdaptiveHTTPTransportFallsBackToHTTP1(t *testing.T) {
	var h1Calls int
	transport := &adaptiveHTTPTransport{
		h1: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			h1Calls++
			return &http.Response{
				StatusCode: http.StatusNoContent,
				ProtoMajor: 1,
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
		h3: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("udp unavailable")
		}),
		probeTimeout: time.Second,
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/tunnel", nil)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	_ = resp.Body.Close()
	if h1Calls != 1 || resp.ProtoMajor != 1 || transport.mode.Load() != httpTransportH1 {
		t.Fatalf("expected sticky HTTP/1.1 fallback, calls=%d proto=%s mode=%d", h1Calls, resp.Proto, transport.mode.Load())
	}
}

func TestAdaptiveHTTPTransportFallsBackAfterHTTP3Failure(t *testing.T) {
	var h1Calls int
	transport := &adaptiveHTTPTransport{
		h1: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			h1Calls++
			return &http.Response{
				StatusCode: http.StatusNoContent,
				ProtoMajor: 1,
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
		h3: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("HTTP/3 connection lost")
		}),
		probeTimeout: time.Second,
	}
	transport.mode.Store(httpTransportH3)

	req, _ := http.NewRequest(http.MethodGet, "https://example.com/tunnel", nil)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	_ = resp.Body.Close()
	if h1Calls != 1 || transport.mode.Load() != httpTransportH1 {
		t.Fatalf("expected fallback after HTTP/3 failure, calls=%d mode=%d", h1Calls, transport.mode.Load())
	}
}

func TestAdaptiveHTTPTransportReprobesHTTP3AfterCooldown(t *testing.T) {
	var h3Calls int
	transport := &adaptiveHTTPTransport{
		h1: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusNoContent,
				ProtoMajor: 1,
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
		h3: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			h3Calls++
			if h3Calls == 1 {
				return nil, errors.New("udp unavailable")
			}
			return &http.Response{
				StatusCode: http.StatusNoContent,
				ProtoMajor: 3,
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
		probeTimeout: time.Second,
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/tunnel", nil)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("initial fallback: %v", err)
	}
	_ = resp.Body.Close()

	transport.h3RetryAt.Store(time.Now().Add(-time.Second).UnixNano())
	resp, err = transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("HTTP/3 retry: %v", err)
	}
	_ = resp.Body.Close()
	if resp.ProtoMajor != 3 || transport.mode.Load() != httpTransportH3 || h3Calls != 3 {
		t.Fatalf("expected HTTP/3 after cooldown, calls=%d proto=%s mode=%d", h3Calls, resp.Proto, transport.mode.Load())
	}
}

func TestAdaptiveHTTPTransportTriesHTTP3AfterHTTP1Failure(t *testing.T) {
	var h3Calls int
	transport := &adaptiveHTTPTransport{
		h1: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("tcp unavailable")
		}),
		h3: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			h3Calls++
			return &http.Response{
				StatusCode: http.StatusNoContent,
				ProtoMajor: 3,
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
		probeTimeout: time.Second,
	}
	transport.mode.Store(httpTransportH1)
	transport.h3RetryAt.Store(time.Now().Add(time.Minute).UnixNano())

	req, _ := http.NewRequest(http.MethodGet, "https://example.com/tunnel", nil)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	_ = resp.Body.Close()
	if resp.ProtoMajor != 3 || h3Calls != 2 || transport.mode.Load() != httpTransportH3 {
		t.Fatalf("expected HTTP/3 after HTTP/1.1 failure, calls=%d proto=%s mode=%d", h3Calls, resp.Proto, transport.mode.Load())
	}
}

func TestRunDownloadPacketRetriesBodyReadWithSameReqID(t *testing.T) {
	var callCount atomic.Int32
	var firstReqID atomic.Value

	firstBody := func() []byte {
		var b bytes.Buffer
		_ = WriteFrame(&b, FrameData, []byte("hello"), 64*1024)
		var second bytes.Buffer
		_ = WriteFrame(&second, FrameData, []byte("world"), 64*1024)
		cut := second.Bytes()
		if len(cut) > 2 {
			cut = cut[:2]
		}
		b.Write(cut)
		return b.Bytes()
	}()

	secondBody := func() []byte {
		var b bytes.Buffer
		_ = WriteFrame(&b, FrameData, []byte("hello"), 64*1024)
		_ = WriteFrame(&b, FrameData, []byte("world"), 64*1024)
		_ = WriteFrame(&b, FrameFIN, nil, 64*1024)
		return b.Bytes()
	}()

	client := &Client{
		cfg: ClientConfig{
			RequestRetryAttempts:  3,
			RequestRetryBackoff:   1 * time.Millisecond,
			PacketPollInterval:    1 * time.Millisecond,
			PacketPollMaxInterval: 2 * time.Millisecond,
		},
		httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			qid := req.URL.Query().Get("req_id")
			if qid == "" {
				t.Fatalf("expected req_id in packet download request")
			}
			if got := firstReqID.Load(); got == nil {
				firstReqID.Store(qid)
			} else if got.(string) != qid {
				t.Fatalf("expected same req_id across body retries, first=%s now=%s", got.(string), qid)
			}

			idx := callCount.Add(1)
			body := secondBody
			if idx == 1 {
				body = firstBody
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		})},
	}

	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	var out bytes.Buffer
	copyDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(&out, right)
		close(copyDone)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := client.runDownloadPacket(ctx, "sid-test", left, 64*1024)
	if err != nil {
		t.Fatalf("runDownloadPacket failed: %v", err)
	}
	_ = left.Close()
	<-copyDone

	if got := out.String(); got != "helloworld" {
		t.Fatalf("unexpected downloaded payload: %q", got)
	}
	if got := callCount.Load(); got < 2 {
		t.Fatalf("expected at least 2 packet download requests, got %d", got)
	}
}

func TestRetryableRequestErrorIncludesConnectionEOF(t *testing.T) {
	if !isRetryableRequestError(io.EOF) {
		t.Fatal("expected EOF before response headers to be retryable")
	}
	if !isRetryableRequestError(io.ErrUnexpectedEOF) {
		t.Fatal("expected interrupted response to be retryable")
	}
}

func TestRetryableRequestErrorIncludesHTTP3StreamFailure(t *testing.T) {
	err := &http3.Error{Remote: true, ErrorCode: http3.ErrCodeRequestCanceled}
	if !isRetryableRequestError(err) {
		t.Fatal("expected HTTP/3 request cancellation to be retryable")
	}
}

func TestStreamDownloadRequiresProtocolFIN(t *testing.T) {
	client := &Client{
		cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t"},
		httpClient: &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		})},
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	if err := client.runDownload(context.Background(), "sid", left, 1024); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("runDownload error = %v, want unexpected EOF", err)
	}
	if !shouldSwitchToPacket(io.ErrUnexpectedEOF) {
		t.Fatal("unexpected EOF should make auto mode prefer packet")
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	if got := parseRetryAfter("2", now); got != 2*time.Second {
		t.Fatalf("delta Retry-After = %v", got)
	}
	if got := parseRetryAfter(now.Add(3*time.Second).Format(http.TimeFormat), now); got != 3*time.Second {
		t.Fatalf("date Retry-After = %v", got)
	}
	if got := parseRetryAfter("invalid", now); got != 0 {
		t.Fatalf("invalid Retry-After = %v", got)
	}
}

func TestPacketDownloadRetryWindowExpires(t *testing.T) {
	client := &Client{cfg: ClientConfig{RetryWindow: 15 * time.Millisecond, RequestTimeout: 5 * time.Millisecond, RetryInitialBackoff: time.Millisecond, RetryMaxBackoff: 2 * time.Millisecond}, httpClient: &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, io.EOF })}}
	start := time.Now()
	_, err := client.doPacketDownloadRequest(context.Background(), "sid", "req")
	if err == nil {
		t.Fatal("expected retry window failure")
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("retry window exceeded predictability bound: %v", elapsed)
	}
}

func TestRetryableCloudflareStatuses(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, 522, 524} {
		if !isRetryableStatus(status) {
			t.Fatalf("status %d should be retryable", status)
		}
	}
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		if isRetryableStatus(status) {
			t.Fatalf("status %d should fail immediately", status)
		}
	}
}

func TestOpenSessionFallsBackToV1OnV2NotFound(t *testing.T) {
	var paths []string
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", Target: "target", RetryWindow: time.Second, RequestTimeout: time.Second}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		paths = append(paths, req.URL.Path)
		if req.URL.Path == "/t/v2/open" {
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("not found")), Header: make(http.Header)}, nil
		}
		body, _ := json.Marshal(OpenResponse{Version: 1, SessionID: "sid", Mode: "packet", MaxFrameSize: 1024})
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
	})}}
	opened, err := client.openSession(context.Background(), "packet")
	if err != nil {
		t.Fatal(err)
	}
	if opened.Version != 1 || len(paths) != 2 || paths[0] != "/t/v2/open" || paths[1] != "/t/v1/open" {
		t.Fatalf("opened=%+v paths=%v", opened, paths)
	}
}

func TestOpenSessionDoesNotFallbackOnAuthorizationFailure(t *testing.T) {
	calls := 0
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", Target: "target", RetryWindow: time.Second, RequestTimeout: time.Second}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader("unauthorized")), Header: make(http.Header)}, nil
	})}}
	if _, err := client.openSession(context.Background(), "packet"); err == nil {
		t.Fatal("expected authorization failure")
	}
	if calls != 1 {
		t.Fatalf("authorization failure made %d requests", calls)
	}
}

func TestCloseSessionUsesRequestTimeout(t *testing.T) {
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", RequestTimeout: 15 * time.Millisecond}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	})}}
	start := time.Now()
	client.closeSession(context.Background(), "sid", "test")
	if elapsed := time.Since(start); elapsed < 10*time.Millisecond || elapsed > 200*time.Millisecond {
		t.Fatalf("close elapsed=%v", elapsed)
	}
}

func TestTunnelConnRejectsShortRequestTimeoutForServerLongPoll(t *testing.T) {
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", Target: "target", Mode: "packet", RequestTimeout: 10 * time.Millisecond, RetryWindow: time.Second, MaxFrameSize: 1024}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/open") {
			body, _ := json.Marshal(OpenResponse{Version: 2, SessionID: "sid", Mode: "packet", MaxFrameSize: 1024, PacketDownloadTimeoutMS: 10})
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})}}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	err := client.tunnelConn(context.Background(), left)
	if err == nil || !strings.Contains(err.Error(), "must exceed") {
		t.Fatalf("err=%v", err)
	}
}

func TestTunnelConnRejectsRetryWindowBeyondResumeGrace(t *testing.T) {
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", Target: "target", Mode: "packet", RequestTimeout: 20 * time.Millisecond, RetryWindow: 20 * time.Millisecond, MaxFrameSize: 1024}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/open") {
			body, _ := json.Marshal(OpenResponse{Version: 2, SessionID: "sid", Mode: "packet", MaxFrameSize: 1024, PacketDownloadTimeoutMS: 10, ResumeGraceMS: 10})
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})}}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	err := client.tunnelConn(context.Background(), left)
	if err == nil || !strings.Contains(err.Error(), "must not exceed") {
		t.Fatalf("err=%v", err)
	}
}

func TestUploadV2RetriesOnlyUnacknowledgedSuffix(t *testing.T) {
	call := 0
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", RetryWindow: time.Second, RequestTimeout: time.Second, RetryInitialBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		call++
		body, _ := io.ReadAll(req.Body)
		header := make(http.Header)
		if call == 1 {
			if req.URL.Query().Get("offset") != "0" || string(body) != "abcde" {
				t.Fatalf("first request offset=%s body=%q", req.URL.Query().Get("offset"), body)
			}
			header.Set(headerAck, "2")
			return &http.Response{StatusCode: http.StatusBadGateway, Header: header, Body: io.NopCloser(strings.NewReader("partial"))}, nil
		}
		if req.URL.Query().Get("offset") != "2" || string(body) != "cde" {
			t.Fatalf("retry offset=%s body=%q", req.URL.Query().Get("offset"), body)
		}
		header.Set(headerAck, "5")
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})}}
	state := &clientResumeState{token: "token"}
	ack, err := client.uploadV2(context.Background(), "sid", 0, []byte("abcde"), false, state)
	if err != nil || ack != 5 || call != 2 {
		t.Fatalf("ack=%d calls=%d err=%v", ack, call, err)
	}
}

func TestUploadV2RetriesGatewayStatusWithoutAck(t *testing.T) {
	call := 0
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", RetryWindow: time.Second, RequestTimeout: time.Second, RetryInitialBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		call++
		header := make(http.Header)
		if call == 1 {
			return &http.Response{StatusCode: 522, Header: header, Body: io.NopCloser(strings.NewReader("cdn error"))}, nil
		}
		header.Set(headerAck, "3")
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})}}
	ack, err := client.uploadV2(context.Background(), "sid", 0, []byte("abc"), false, &clientResumeState{token: "token"})
	if err != nil || ack != 3 || call != 2 {
		t.Fatalf("ack=%d calls=%d err=%v", ack, call, err)
	}
}

func TestUploadV2ContinuesAfterShortSuccessfulAck(t *testing.T) {
	call := 0
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", RetryWindow: time.Second, RequestTimeout: time.Second}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		call++
		body, _ := io.ReadAll(req.Body)
		header := make(http.Header)
		if call == 1 {
			header.Set(headerAck, "2")
			return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		}
		if req.URL.Query().Get("offset") != "2" || string(body) != "cde" {
			t.Fatalf("retry offset=%s body=%q", req.URL.Query().Get("offset"), body)
		}
		header.Set(headerAck, "5")
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})}}
	ack, err := client.uploadV2(context.Background(), "sid", 0, []byte("abcde"), false, &clientResumeState{})
	if err != nil || ack != 5 || call != 2 {
		t.Fatalf("ack=%d calls=%d err=%v", ack, call, err)
	}
}

type responseReadError struct{}

func (responseReadError) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (responseReadError) Close() error             { return nil }

type partialResponseBody struct {
	data []byte
	sent bool
	err  error
}

func (b *partialResponseBody) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		return copy(p, b.data), nil
	}
	if b.err != nil {
		return 0, b.err
	}
	return 0, io.ErrUnexpectedEOF
}
func (b *partialResponseBody) Close() error { return nil }

func TestDownloadV2RecoversHTTP3BodyFailureFromAckedOffset(t *testing.T) {
	downloadCalls, ackCalls := 0, 0
	h3Err := &http3.Error{Remote: true, ErrorCode: http3.ErrCodeRequestIncomplete}
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", RetryWindow: time.Second, RequestTimeout: time.Second, RetryInitialBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "/ack/") {
			ackCalls++
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}, nil
		}
		downloadCalls++
		h := make(http.Header)
		h.Set(headerNextOffset, "4")
		if downloadCalls == 1 {
			return &http.Response{StatusCode: http.StatusOK, Header: h, Body: &partialResponseBody{data: []byte("ta"), err: h3Err}}, nil
		}
		if got := req.URL.Query().Get("offset"); got != "2" {
			t.Fatalf("retry offset=%s, want 2", got)
		}
		h.Set(headerFIN, "1")
		return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader("il"))}, nil
	})}}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	got := make(chan string, 1)
	go func() {
		b := make([]byte, 4)
		_, _ = io.ReadFull(right, b)
		got <- string(b)
	}()
	if err := client.runDownloadV2(context.Background(), "sid", left, &clientResumeState{}); err != nil {
		t.Fatal(err)
	}
	if data := <-got; data != "tail" || downloadCalls != 2 || ackCalls != 2 {
		t.Fatalf("data=%q downloads=%d acks=%d", data, downloadCalls, ackCalls)
	}
}

func TestUploadV2FINResponseLossRecovers(t *testing.T) {
	uploadCalls, resumeCalls := 0, 0
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", RetryWindow: time.Second, RequestTimeout: time.Second, RetryInitialBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(req.URL.Path, "/upload/"):
			uploadCalls++
			if uploadCalls == 1 {
				return nil, io.ErrUnexpectedEOF
			}
			h := make(http.Header)
			h.Set(headerAck, "0")
			return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		case strings.Contains(req.URL.Path, "/resume/"):
			resumeCalls++
			body, _ := json.Marshal(map[string]any{"resume_token": "rotated", "upload_acked_offset": 0})
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
		}
		return nil, fmt.Errorf("unexpected path %s", req.URL.Path)
	})}}
	ack, err := client.uploadV2(context.Background(), "sid", 0, nil, true, &clientResumeState{token: "token"})
	if err != nil || ack != 0 || uploadCalls != 2 || resumeCalls != 1 {
		t.Fatalf("ack=%d uploads=%d resumes=%d err=%v", ack, uploadCalls, resumeCalls, err)
	}
}

func TestDownloadV2TruncatedTailRecoversFIN(t *testing.T) {
	downloadCalls, ackCalls := 0, 0
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", RetryWindow: time.Second, RequestTimeout: time.Second, RetryInitialBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "/ack/") {
			ackCalls++
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}, nil
		}
		downloadCalls++
		h := make(http.Header)
		h.Set(headerNextOffset, "4")
		h.Set(headerFIN, "1")
		if downloadCalls == 1 {
			return &http.Response{StatusCode: http.StatusOK, Header: h, Body: &partialResponseBody{data: []byte("tail")}}, nil
		}
		if req.URL.Query().Get("offset") != "4" {
			t.Fatalf("retry offset=%s", req.URL.Query().Get("offset"))
		}
		return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})}}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	got := make(chan string, 1)
	go func() { b := make([]byte, 4); _, _ = io.ReadFull(right, b); got <- string(b) }()
	if err := client.runDownloadV2(context.Background(), "sid", left, &clientResumeState{}); err != nil {
		t.Fatal(err)
	}
	if data := <-got; data != "tail" || downloadCalls != 2 || ackCalls != 1 {
		t.Fatalf("data=%q downloads=%d acks=%d", data, downloadCalls, ackCalls)
	}
}

func TestDownloadV2InterruptedBodiesRespectRetryWindow(t *testing.T) {
	calls := 0
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", RetryWindow: 20 * time.Millisecond, RequestTimeout: time.Second, RetryInitialBackoff: 2 * time.Millisecond, RetryMaxBackoff: 4 * time.Millisecond}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		h := make(http.Header)
		h.Set(headerNextOffset, "0")
		return &http.Response{StatusCode: http.StatusOK, Header: h, Body: responseReadError{}}, nil
	})}}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	start := time.Now()
	err := client.runDownloadV2(context.Background(), "sid", left, &clientResumeState{})
	if err == nil || time.Since(start) < 15*time.Millisecond || calls > 20 {
		t.Fatalf("err=%v elapsed=%v calls=%d", err, time.Since(start), calls)
	}
}

func TestDownloadV2HonorsRetryAfter(t *testing.T) {
	calls := 0
	client := &Client{cfg: ClientConfig{ServerURL: "https://example.com", TunnelPath: "/t", RetryWindow: time.Second, RequestTimeout: time.Second}, httpClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		h := make(http.Header)
		if calls == 1 {
			h.Set("Retry-After", "0.02")
			return &http.Response{StatusCode: 522, Header: h, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		}
		h.Set(headerNextOffset, "0")
		h.Set(headerFIN, "1")
		return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})}}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	start := time.Now()
	if err := client.runDownloadV2(context.Background(), "sid", left, &clientResumeState{}); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 15*time.Millisecond || calls != 2 {
		t.Fatalf("elapsed=%v calls=%d", elapsed, calls)
	}
}

func TestClientEndToEnd(t *testing.T) {
	targetAddr := startEchoTarget(t)

	h, err := NewServer(ServerConfig{
		TunnelPath:         "/_tunnel/test",
		AuthToken:          "token",
		AllowTargets:       []string{targetAddr},
		MaxFrameSize:       64 * 1024,
		SessionIdleTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer h.Close()

	ts := httptest.NewServer(h)
	defer ts.Close()

	client, err := NewClient(ClientConfig{
		Listen:       "127.0.0.1:0",
		ServerURL:    ts.URL,
		TunnelPath:   "/_tunnel/test",
		Target:       targetAddr,
		AuthToken:    "token",
		Mode:         "auto",
		MaxFrameSize: 64 * 1024,
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Close()

	addr := client.ListenAddr()
	if addr == "" {
		t.Fatal("empty listen addr")
	}

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial local tunnel: %v", err)
	}
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		t.Fatal("expected *net.TCPConn")
	}

	_, err = tcpConn.Write([]byte("hello-httptun-client"))
	if err != nil {
		tcpConn.Close()
		t.Fatalf("write local conn: %v", err)
	}
	_ = tcpConn.CloseWrite()

	resp, err := io.ReadAll(tcpConn)
	tcpConn.Close()
	if err != nil {
		t.Fatalf("read local conn: %v", err)
	}
	if string(resp) != "hello-httptun-client" {
		t.Fatalf("unexpected tunnel response: %q", string(resp))
	}
}

func TestClientPacketV2LargeDownloadPreservesBytes(t *testing.T) {
	const payloadSize = 32 * 1024 * 1024
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte((i*31 + 7) % 251)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		var trigger [1]byte
		if _, readErr := io.ReadFull(conn, trigger[:]); readErr != nil {
			return
		}
		_, _ = conn.Write(payload)
	}()

	h, err := NewServer(ServerConfig{
		TunnelPath:         "/_tunnel/test",
		AuthToken:          "token",
		AllowTargets:       []string{ln.Addr().String()},
		Mode:               "packet",
		MaxFrameSize:       64 * 1024,
		SessionIdleTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ts := httptest.NewServer(h)
	defer ts.Close()

	client, err := NewClient(ClientConfig{
		Listen:       "127.0.0.1:0",
		ServerURL:    ts.URL,
		TunnelPath:   "/_tunnel/test",
		Target:       ln.Addr().String(),
		AuthToken:    "token",
		Mode:         "packet",
		MaxFrameSize: 64 * 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		client.Close()
	})

	conn, err := net.DialTimeout("tcp", client.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tcpConn := conn.(*net.TCPConn)
	if _, err := tcpConn.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(tcpConn)
	_ = tcpConn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("large download mismatch: got=%d want=%d", len(got), len(payload))
	}
}

func TestClientPacketV2LargeDownloadOverHTTP3(t *testing.T) {
	const payloadSize = 16 * 1024 * 1024
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte((i*29 + 13) % 251)
	}
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	go func() {
		conn, acceptErr := target.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		var trigger [1]byte
		if _, readErr := io.ReadFull(conn, trigger[:]); readErr == nil {
			_, _ = conn.Write(payload)
		}
	}()

	h, err := NewServer(ServerConfig{
		TunnelPath:         "/_tunnel/test",
		AuthToken:          "token",
		AllowTargets:       []string{target.Addr().String()},
		Mode:               "packet",
		MaxFrameSize:       64 * 1024,
		SessionIdleTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	certSource := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(certSource.Close)
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h3Server := &http3.Server{
		Handler:   h,
		TLSConfig: &tls.Config{Certificates: certSource.TLS.Certificates},
	}
	t.Cleanup(func() {
		_ = h3Server.Close()
		_ = packetConn.Close()
	})
	go func() { _ = h3Server.Serve(packetConn) }()

	client, err := NewClient(ClientConfig{
		Listen:     "127.0.0.1:0",
		ServerURL:  "https://" + packetConn.LocalAddr().String(),
		TunnelPath: "/_tunnel/test",
		Target:     target.Addr().String(),
		AuthToken:  "token",
		Mode:       "packet",
	})
	if err != nil {
		t.Fatal(err)
	}
	adaptive := client.httpClient.Transport.(*adaptiveHTTPTransport)
	adaptive.h3Transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec -- test server certificate
	ctx, cancel := context.WithCancel(context.Background())
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		client.Close()
	})

	conn, err := net.DialTimeout("tcp", client.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tcpConn := conn.(*net.TCPConn)
	if _, err := tcpConn.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(tcpConn)
	_ = tcpConn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("HTTP/3 large download mismatch: got=%d want=%d", len(got), len(payload))
	}
}

func TestClientPacketV2CarriesLargeHTTPSResponseThroughSOCKS5(t *testing.T) {
	const payloadSize = 16 * 1024 * 1024
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte((i*17 + 11) % 251)
	}
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = w.Write(payload)
	}))
	t.Cleanup(origin.Close)

	var proxyHits int32
	socksAddr := startSocks5Proxy(t, &proxyHits, "", "")
	h, err := NewServer(ServerConfig{
		TunnelPath:         "/_tunnel/test",
		AuthToken:          "token",
		AllowTargets:       []string{socksAddr},
		Mode:               "packet",
		MaxFrameSize:       64 * 1024,
		SessionIdleTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	outer := httptest.NewTLSServer(h)
	t.Cleanup(outer.Close)

	disableHTTP3 := false
	client, err := NewClient(ClientConfig{
		Listen:      "127.0.0.1:0",
		ServerURL:   outer.URL,
		TunnelPath:  "/_tunnel/test",
		Target:      socksAddr,
		AuthToken:   "token",
		Mode:        "packet",
		EnableHTTP3: &disableHTTP3,
	})
	if err != nil {
		t.Fatal(err)
	}
	client.httpClient.Transport.(*http.Transport).TLSClientConfig = outer.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	ctx, cancel := context.WithCancel(context.Background())
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		client.Close()
	})

	socksDialer, err := proxy.SOCKS5("tcp", client.ListenAddr(), nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	transport := origin.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(_ context.Context, network, address string) (net.Conn, error) {
		return socksDialer.Dial(network, address)
	}
	httpClient := &http.Client{Transport: transport}
	resp, err := httpClient.Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("HTTPS-over-SOCKS payload mismatch: got=%d want=%d", len(got), len(payload))
	}
	if atomic.LoadInt32(&proxyHits) == 0 {
		t.Fatal("SOCKS5 target was not used")
	}
	transport.CloseIdleConnections()
}

func TestParseSocks5Proxy(t *testing.T) {
	addr, auth, err := parseSocks5Proxy("127.0.0.1:1080")
	if err != nil {
		t.Fatalf("parse host:port: %v", err)
	}
	if addr != "127.0.0.1:1080" || auth != nil {
		t.Fatalf("unexpected host:port result addr=%q auth=%v", addr, auth)
	}

	addr, auth, err = parseSocks5Proxy("socks5://user:pass@10.0.0.1:1080")
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	if addr != "10.0.0.1:1080" {
		t.Fatalf("unexpected addr %q", addr)
	}
	if auth == nil || auth.User != "user" || auth.Password != "pass" {
		t.Fatalf("unexpected auth %+v", auth)
	}

	if _, _, err := parseSocks5Proxy("http://10.0.0.1:1080"); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
}

func TestClientThroughSocks5Proxy(t *testing.T) {
	targetAddr := startEchoTarget(t)

	h, err := NewServer(ServerConfig{
		TunnelPath:         "/_tunnel/test",
		AuthToken:          "token",
		AllowTargets:       []string{targetAddr},
		MaxFrameSize:       64 * 1024,
		SessionIdleTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer h.Close()

	ts := httptest.NewServer(h)
	defer ts.Close()

	var proxyHits int32
	proxyAddr := startSocks5Proxy(t, &proxyHits, "", "")

	runSocks5TunnelCheck(t, ts.URL, targetAddr, proxyAddr, "hello-socks5", &proxyHits)
}

func TestClientThroughSocks5ProxyWithAuth(t *testing.T) {
	targetAddr := startEchoTarget(t)

	h, err := NewServer(ServerConfig{
		TunnelPath:         "/_tunnel/test",
		AuthToken:          "token",
		AllowTargets:       []string{targetAddr},
		MaxFrameSize:       64 * 1024,
		SessionIdleTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer h.Close()

	ts := httptest.NewServer(h)
	defer ts.Close()

	var proxyHits int32
	host := startSocks5Proxy(t, &proxyHits, "alice", "s3cret")
	proxyURL := "socks5://alice:s3cret@" + host

	runSocks5TunnelCheck(t, ts.URL, targetAddr, proxyURL, "hello-socks5-auth", &proxyHits)
}

// runSocks5TunnelCheck wires a client through the given socks5 proxy spec, pushes
// payload through the tunnel, and asserts the echo response plus proxy usage.
func runSocks5TunnelCheck(t *testing.T, serverURL, targetAddr, proxySpec, payload string, hits *int32) {
	t.Helper()

	client, err := NewClient(ClientConfig{
		Listen:       "127.0.0.1:0",
		ServerURL:    serverURL,
		TunnelPath:   "/_tunnel/test",
		Target:       targetAddr,
		AuthToken:    "token",
		Mode:         "auto",
		Socks5Proxy:  proxySpec,
		MaxFrameSize: 64 * 1024,
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Close()

	conn, err := net.DialTimeout("tcp", client.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial local tunnel: %v", err)
	}
	tcpConn := conn.(*net.TCPConn)

	if _, err := tcpConn.Write([]byte(payload)); err != nil {
		tcpConn.Close()
		t.Fatalf("write local conn: %v", err)
	}
	_ = tcpConn.CloseWrite()

	resp, err := io.ReadAll(tcpConn)
	tcpConn.Close()
	if err != nil {
		t.Fatalf("read local conn: %v", err)
	}
	if string(resp) != payload {
		t.Fatalf("unexpected response: %q", string(resp))
	}
	if atomic.LoadInt32(hits) == 0 {
		t.Fatal("expected traffic to flow through the socks5 proxy")
	}
}

// startSocks5Proxy starts a minimal SOCKS5 CONNECT proxy for tests and returns
// its address. When wantUser is non-empty, username/password auth (RFC 1929) is
// required. hits is incremented for each accepted CONNECT.
func startSocks5Proxy(t *testing.T, hits *int32, wantUser, wantPass string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				if err := serveSocks5Conn(c, hits, wantUser, wantPass); err != nil {
					_ = c.Close()
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func serveSocks5Conn(c net.Conn, hits *int32, wantUser, wantPass string) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(c, header); err != nil {
		return err
	}
	if header[0] != 0x05 {
		return fmt.Errorf("unexpected socks version %d", header[0])
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return err
	}

	requireAuth := wantUser != ""
	if requireAuth {
		// Reply: version 5, username/password auth.
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
			return err
		}
		if err := readSocks5Auth(c, wantUser, wantPass); err != nil {
			return err
		}
	} else {
		// Reply: version 5, no-auth.
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return err
		}
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return err
	}
	if req[1] != 0x01 { // CONNECT
		return fmt.Errorf("unsupported command %d", req[1])
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		host = net.IP(buf).String()
	case 0x03: // domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return err
		}
		buf := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		host = string(buf)
	case 0x04: // IPv6
		buf := make([]byte, 16)
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		host = net.IP(buf).String()
	default:
		return fmt.Errorf("unsupported address type %d", req[3])
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		return err
	}
	port := binary.BigEndian.Uint16(portBuf)

	upstream, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return err
	}
	atomic.AddInt32(hits, 1)

	// Reply success with a dummy bound address.
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = upstream.Close()
		return err
	}

	go func() {
		_, _ = io.Copy(upstream, c)
		_ = upstream.Close()
	}()
	_, _ = io.Copy(c, upstream)
	_ = c.Close()
	return nil
}

// readSocks5Auth performs the server side of RFC 1929 username/password auth and
// verifies the supplied credentials.
func readSocks5Auth(c net.Conn, wantUser, wantPass string) error {
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil {
		return err
	}
	if head[0] != 0x01 {
		return fmt.Errorf("unexpected auth version %d", head[0])
	}
	user := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, user); err != nil {
		return err
	}
	plen := make([]byte, 1)
	if _, err := io.ReadFull(c, plen); err != nil {
		return err
	}
	pass := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(c, pass); err != nil {
		return err
	}
	if string(user) != wantUser || string(pass) != wantPass {
		_, _ = c.Write([]byte{0x01, 0x01}) // auth failure
		return fmt.Errorf("bad credentials")
	}
	if _, err := c.Write([]byte{0x01, 0x00}); err != nil { // auth success
		return err
	}
	return nil
}

func TestClientEndToEndPacketMode(t *testing.T) {
	targetAddr := startEchoTarget(t)

	h, err := NewServer(ServerConfig{
		TunnelPath:         "/_tunnel/test",
		AuthToken:          "token",
		AllowTargets:       []string{targetAddr},
		Mode:               "auto",
		MaxFrameSize:       64 * 1024,
		SessionIdleTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer h.Close()

	ts := httptest.NewServer(h)
	defer ts.Close()

	client, err := NewClient(ClientConfig{
		Listen:       "127.0.0.1:0",
		ServerURL:    ts.URL,
		TunnelPath:   "/_tunnel/test",
		Target:       targetAddr,
		AuthToken:    "token",
		Mode:         "packet",
		MaxFrameSize: 64 * 1024,
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Close()

	addr := client.ListenAddr()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial local tunnel: %v", err)
	}
	tcpConn := conn.(*net.TCPConn)

	_, err = tcpConn.Write([]byte("hello-packet"))
	if err != nil {
		tcpConn.Close()
		t.Fatalf("write local conn: %v", err)
	}
	_ = tcpConn.CloseWrite()

	resp, err := io.ReadAll(tcpConn)
	tcpConn.Close()
	if err != nil {
		t.Fatalf("read local conn: %v", err)
	}
	if string(resp) != "hello-packet" {
		t.Fatalf("unexpected packet response: %q", string(resp))
	}
}
