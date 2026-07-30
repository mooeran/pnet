package httptun

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/proxy"
)

const (
	httpTransportUnknown int32 = iota
	httpTransportH3
	httpTransportH1

	http3RetryInitial = 30 * time.Second
	http3RetryMax     = 10 * time.Minute

	defaultRequestRetryAttempts = 3
	defaultRequestRetryBackoff  = 200 * time.Millisecond
	maxRequestRetryBackoff      = 2 * time.Second
	controlResponseBodyLimit    = 1 << 20
	errorResponseBodyLimit      = 64 << 10
)

type ClientConfig struct {
	Name        string
	Listen      string
	ServerURL   string
	TunnelPath  string
	Target      string
	AuthToken   string
	Mode        string
	EnableHTTP3 *bool

	// Socks5Proxy routes the HTTP connection to ServerURL through an upstream
	// SOCKS5 proxy. Accepts either "host:port" or a URL with optional
	// credentials, e.g. "socks5://user:pass@host:port".
	Socks5Proxy string

	DialTimeout    time.Duration
	RequestTimeout time.Duration
	// RequestRetryAttempts controls lightweight retries for selected control
	// requests (e.g. open session, packet-mode download poll). Default: 3.
	RequestRetryAttempts int
	// RequestRetryBackoff is the base delay for retry backoff. The client uses
	// exponential backoff capped by maxRequestRetryBackoff. Default: 200ms.
	RequestRetryBackoff time.Duration
	RetryWindow         time.Duration
	RetryInitialBackoff time.Duration
	RetryMaxBackoff     time.Duration
	ResumeBufferSize    int

	MaxFrameSize int

	// PacketPollInterval is the base interval for packet-mode download polling.
	// The client uses adaptive back-off: the interval doubles on empty responses
	// (up to PacketPollMaxInterval) and resets to PacketPollInterval when data
	// arrives. Default: 100ms.
	PacketPollInterval time.Duration
	// PacketPollMaxInterval caps the adaptive back-off. Default: 1s.
	PacketPollMaxInterval time.Duration
}

type Client struct {
	cfg          ClientConfig
	httpClient   *http.Client
	preferPacket atomic.Bool

	mu       sync.RWMutex
	listener net.Listener
	wg       sync.WaitGroup
}

type adaptiveHTTPTransport struct {
	h1           http.RoundTripper
	h3           http.RoundTripper
	h3Transport  *http3.Transport
	probeTimeout time.Duration
	mode         atomic.Int32
	h3RetryAt    atomic.Int64
	h3Backoff    atomic.Int64
	probeMu      sync.Mutex
	retryMu      sync.Mutex
}

type httpStatusError struct {
	Op         string
	StatusCode int
	Body       string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("%s failed: status=%d", e.Op, e.StatusCode)
}

func NewClient(cfg ClientConfig) (*Client, error) {
	if strings.TrimSpace(cfg.Listen) == "" {
		return nil, fmt.Errorf("listen is required")
	}
	if strings.TrimSpace(cfg.ServerURL) == "" {
		return nil, fmt.Errorf("server url is required")
	}
	if err := validateServerURL(cfg.ServerURL); err != nil {
		return nil, fmt.Errorf("server url: %w", err)
	}
	if strings.TrimSpace(cfg.TunnelPath) == "" {
		return nil, fmt.Errorf("tunnel path is required")
	}
	if strings.TrimSpace(cfg.Target) == "" {
		return nil, fmt.Errorf("target is required")
	}
	if strings.TrimSpace(cfg.Mode) == "" {
		cfg.Mode = "auto"
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 20 * time.Second
	}
	if cfg.MaxFrameSize <= 0 {
		cfg.MaxFrameSize = 64 * 1024
	}
	if cfg.PacketPollInterval <= 0 {
		cfg.PacketPollInterval = 100 * time.Millisecond
	}
	if cfg.PacketPollMaxInterval <= 0 {
		cfg.PacketPollMaxInterval = time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 8 * time.Second
	}
	if cfg.RequestRetryAttempts <= 0 {
		cfg.RequestRetryAttempts = defaultRequestRetryAttempts
	}
	if cfg.RequestRetryBackoff <= 0 {
		cfg.RequestRetryBackoff = defaultRequestRetryBackoff
	}
	if cfg.RetryWindow <= 0 {
		cfg.RetryWindow = 60 * time.Second
	}
	if cfg.RetryInitialBackoff <= 0 {
		cfg.RetryInitialBackoff = 300 * time.Millisecond
	}
	if cfg.RetryMaxBackoff <= 0 {
		cfg.RetryMaxBackoff = 5 * time.Second
	}
	if cfg.ResumeBufferSize <= 0 {
		cfg.ResumeBufferSize = 4 * 1024 * 1024
	}

	transport := &http.Transport{
		// Keep-alive reduces connection overhead and helps with rate limiting.
		DisableKeepAlives:   false,
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     60 * time.Second,
		// Keep HTTP/2 disabled. HTTPS falls back from HTTP/3 to HTTP/1.1.
		TLSNextProto: make(map[string]func(string, *tls.Conn) http.RoundTripper),
	}
	if strings.TrimSpace(cfg.Socks5Proxy) != "" {
		dialContext, err := socks5DialContext(cfg.Socks5Proxy, cfg.DialTimeout)
		if err != nil {
			return nil, err
		}
		transport.DialContext = dialContext
	} else {
		transport.DialContext = (&net.Dialer{Timeout: cfg.DialTimeout}).DialContext
	}
	var roundTripper http.RoundTripper = transport
	if cfg.http3Enabled() && strings.TrimSpace(cfg.Socks5Proxy) == "" {
		h3Transport := &http3.Transport{
			QUICConfig: &quic.Config{HandshakeIdleTimeout: cfg.DialTimeout},
		}
		roundTripper = &adaptiveHTTPTransport{
			h1:           transport,
			h3:           h3Transport,
			h3Transport:  h3Transport,
			probeTimeout: cfg.DialTimeout,
		}
	}
	return &Client{
		cfg: cfg,
		httpClient: &http.Client{
			Transport: roundTripper,
		},
	}, nil
}

func (c ClientConfig) http3Enabled() bool {
	return c.EnableHTTP3 == nil || *c.EnableHTTP3
}

func (t *adaptiveHTTPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return t.h1.RoundTrip(req)
	}

	mode := t.selectTransport(req)
	if mode == httpTransportH1 {
		resp, err := t.h1.RoundTrip(req)
		if err == nil {
			return resp, nil
		}
		// A TCP failure overrides the HTTP/3 cooldown. Unsafe requests are not
		// replayed, but the next request will immediately probe HTTP/3.
		t.mode.CompareAndSwap(httpTransportH1, httpTransportUnknown)
		t.h3RetryAt.Store(0)
		if isSafeTransportRetry(req) && t.selectTransport(req) == httpTransportH3 {
			return t.h3.RoundTrip(req)
		}
		return nil, err
	}

	resp, err := t.h3.RoundTrip(req)
	if err == nil {
		return resp, nil
	}
	t.fallbackToHTTP1()
	if isSafeTransportRetry(req) {
		return t.h1.RoundTrip(req)
	}
	return nil, err
}

func (t *adaptiveHTTPTransport) selectTransport(req *http.Request) int32 {
	mode := t.mode.Load()
	if mode == httpTransportH3 {
		return mode
	}
	if mode == httpTransportH1 && time.Now().UnixNano() < t.h3RetryAt.Load() {
		return mode
	}
	return t.probeHTTP3(req)
}

func (t *adaptiveHTTPTransport) probeHTTP3(req *http.Request) int32 {
	t.probeMu.Lock()
	defer t.probeMu.Unlock()
	mode := t.mode.Load()
	if mode == httpTransportH3 {
		return mode
	}
	if mode == httpTransportH1 && time.Now().UnixNano() < t.h3RetryAt.Load() {
		return mode
	}

	ctx, cancel := context.WithTimeout(req.Context(), t.probeTimeout)
	defer cancel()
	probe := req.Clone(ctx)
	probe.Method = http.MethodHead
	probe.Body = nil
	probe.GetBody = nil
	probe.ContentLength = 0

	resp, err := t.h3.RoundTrip(probe)
	if err != nil {
		t.fallbackToHTTP1()
		return httpTransportH1
	}
	_ = resp.Body.Close()
	t.h3Backoff.Store(0)
	t.h3RetryAt.Store(0)
	t.mode.Store(httpTransportH3)
	return httpTransportH3
}

func (t *adaptiveHTTPTransport) fallbackToHTTP1() {
	t.retryMu.Lock()
	defer t.retryMu.Unlock()
	now := time.Now()
	if t.mode.Swap(httpTransportH1) == httpTransportH1 && now.UnixNano() < t.h3RetryAt.Load() {
		return
	}
	backoff := time.Duration(t.h3Backoff.Load())
	if backoff <= 0 {
		backoff = http3RetryInitial
	} else {
		backoff *= 2
		if backoff > http3RetryMax {
			backoff = http3RetryMax
		}
	}
	t.h3Backoff.Store(int64(backoff))
	t.h3RetryAt.Store(now.Add(backoff).UnixNano())
}

func isSafeTransportRetry(req *http.Request) bool {
	return req.Body == nil && (req.Method == http.MethodGet || req.Method == http.MethodHead)
}

func (t *adaptiveHTTPTransport) CloseIdleConnections() {
	if closer, ok := t.h1.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
	if t.h3Transport != nil {
		t.h3Transport.CloseIdleConnections()
	}
}

// socks5DialContext builds a DialContext that connects through an upstream
// SOCKS5 proxy. raw may be a plain "host:port" address or a URL such as
// "socks5://user:pass@host:port".
func socks5DialContext(raw string, timeout time.Duration) (func(context.Context, string, string) (net.Conn, error), error) {
	addr, auth, err := parseSocks5Proxy(raw)
	if err != nil {
		return nil, err
	}

	forward := &net.Dialer{Timeout: timeout}
	dialer, err := proxy.SOCKS5("tcp", addr, auth, forward)
	if err != nil {
		return nil, fmt.Errorf("create socks5 dialer for %s: %w", addr, err)
	}

	if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
		return ctxDialer.DialContext, nil
	}
	return func(_ context.Context, network, address string) (net.Conn, error) {
		return dialer.Dial(network, address)
	}, nil
}

// parseSocks5Proxy normalizes a SOCKS5 proxy spec into its address and optional
// auth. It accepts "host:port" or "socks5://[user:pass@]host:port".
func parseSocks5Proxy(raw string) (string, *proxy.Auth, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		return raw, nil, nil
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", nil, fmt.Errorf("invalid socks5 proxy url %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
	default:
		return "", nil, fmt.Errorf("unsupported socks5 proxy scheme %q (want socks5)", u.Scheme)
	}
	if u.Host == "" {
		return "", nil, fmt.Errorf("socks5 proxy url %q missing host", raw)
	}

	var auth *proxy.Auth
	if u.User != nil {
		password, _ := u.User.Password()
		auth = &proxy.Auth{User: u.User.Username(), Password: password}
	}
	return u.Host, auth, nil
}

func (c *Client) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", c.cfg.Listen)
	if err != nil {
		return err
	}
	log.WithFields(log.Fields{
		"name":   c.clientName(),
		"listen": c.cfg.Listen,
		"mode":   c.cfg.Mode,
	}).Info("httptun client listener started")
	log.WithFields(log.Fields{"name": c.clientName(), "server": c.serverLogURL(), "target": c.cfg.Target}).Debug("httptun client route configured")

	c.mu.Lock()
	c.listener = ln
	c.mu.Unlock()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-ctx.Done():
					log.WithField("name", c.clientName()).Debug("httptun client listener closed")
					return
				default:
					log.WithFields(log.Fields{
						"name":   c.clientName(),
						"listen": c.cfg.Listen,
					}).WithError(err).Warn("httptun client accept failed")
					return
				}
			}

			c.wg.Add(1)
			go func(localConn net.Conn) {
				defer c.wg.Done()
				defer localConn.Close()
				log.WithFields(log.Fields{
					"name":        c.clientName(),
					"local_addr":  localConn.LocalAddr().String(),
					"remote_addr": localConn.RemoteAddr().String(),
				}).Debug("httptun client accepted local connection")
				if err := c.tunnelConn(ctx, localConn); err != nil {
					log.WithFields(log.Fields{
						"name":        c.clientName(),
						"local_addr":  localConn.LocalAddr().String(),
						"remote_addr": localConn.RemoteAddr().String(),
					}).WithError(err).Warn("httptun client tunnel connection failed")
				}
			}(conn)
		}
	}()

	go func() {
		<-ctx.Done()
		c.Close()
	}()
	return nil
}

func (c *Client) ListenAddr() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.listener == nil {
		return ""
	}
	return c.listener.Addr().String()
}

func (c *Client) Close() {
	c.mu.Lock()
	ln := c.listener
	c.listener = nil
	c.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	c.wg.Wait()
	if closer, ok := c.httpClient.Transport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func (c *Client) tunnelConn(parent context.Context, localConn net.Conn) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	reqMode := c.sessionRequestMode()
	opened, err := c.openSession(ctx, reqMode)
	if err != nil {
		return err
	}
	defer c.closeSession(context.Background(), opened.SessionID, "client_closed")
	mode := strings.ToLower(strings.TrimSpace(opened.Mode))
	if mode == "" {
		mode = reqMode
	}
	if mode == "" || mode == "auto" {
		mode = "stream"
	}
	if mode == "packet" && opened.Version == 2 && opened.PacketDownloadTimeoutMS > 0 {
		serverWait := time.Duration(opened.PacketDownloadTimeoutMS) * time.Millisecond
		if c.requestTimeout() <= serverWait {
			return fmt.Errorf("request_timeout %s must exceed server packet_download_timeout %s", c.requestTimeout(), serverWait)
		}
	}
	if mode == "packet" && opened.Version == 2 && opened.ResumeGraceMS > 0 {
		serverGrace := time.Duration(opened.ResumeGraceMS) * time.Millisecond
		if c.retryWindow() > serverGrace {
			return fmt.Errorf("retry_window %s must not exceed server resume_grace_period %s", c.retryWindow(), serverGrace)
		}
	}
	log.WithFields(log.Fields{
		"name":       c.clientName(),
		"session_id": opened.SessionID,
		"mode":       mode,
		"req_mode":   reqMode,
	}).Debug("httptun client session established")

	frameSize := opened.MaxFrameSize
	if frameSize <= 0 {
		frameSize = c.cfg.MaxFrameSize
	}

	uploadErrCh := make(chan error, 1)
	downloadErrCh := make(chan error, 1)

	if mode == "packet" && opened.Version == 2 {
		resume := &clientResumeState{token: opened.ResumeToken}
		go func() { uploadErrCh <- c.runUploadV2(ctx, opened.SessionID, localConn, frameSize, resume) }()
		go func() { downloadErrCh <- c.runDownloadV2(ctx, opened.SessionID, localConn, resume) }()
	} else if mode == "packet" {
		go func() {
			uploadErrCh <- c.runUploadPacket(ctx, opened.SessionID, localConn, frameSize)
		}()
		go func() {
			downloadErrCh <- c.runDownloadPacket(ctx, opened.SessionID, localConn, frameSize)
		}()
	} else {
		go func() {
			uploadErrCh <- c.runUpload(ctx, opened.SessionID, localConn, frameSize)
		}()
		go func() {
			downloadErrCh <- c.runDownload(ctx, opened.SessionID, localConn, frameSize)
		}()
	}

	for i := 0; i < 2; i++ {
		select {
		case err := <-uploadErrCh:
			if err != nil {
				c.maybePreferPacket(mode, err)
				return fmt.Errorf("%s upload session=%s: %w", mode, opened.SessionID, err)
			}
		case err := <-downloadErrCh:
			if err != nil {
				c.maybePreferPacket(mode, err)
				return fmt.Errorf("%s download session=%s: %w", mode, opened.SessionID, err)
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	return nil
}

func (c *Client) openSession(ctx context.Context, reqMode string) (OpenResponse, error) {
	opened, err := c.openSessionVersion(ctx, reqMode, 2)
	var statusErr *httpStatusError
	if err != nil && errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
		return c.openSessionVersion(ctx, reqMode, 1)
	}
	return opened, err
}

func (c *Client) openSessionVersion(ctx context.Context, reqMode string, version int) (OpenResponse, error) {
	retryCtx, cancel := context.WithTimeout(ctx, c.retryWindow())
	defer cancel()
	url := c.endpoint(fmt.Sprintf("/v%d/open", version))
	openReqID := newPacketRequestID()
	body, _ := json.Marshal(OpenRequest{Version: version, Target: c.cfg.Target, Mode: reqMode, ClientID: openReqID})

	for attempt := 1; ; attempt++ {
		reqCtx, reqCancel := context.WithTimeout(retryCtx, c.requestTimeout())
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			reqCancel()
			return OpenResponse{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		c.addAuth(req)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			reqCancel()
			if !isRetryableRequestError(err) || retryCtx.Err() != nil {
				return OpenResponse{}, fmt.Errorf("open session request: %w", err)
			}
			log.WithFields(log.Fields{
				"name":    c.clientName(),
				"server":  c.serverLogURL(),
				"attempt": attempt,
			}).WithError(err).Warn("httptun client open session request failed, retrying")
			if err := c.waitRetry(retryCtx, attempt, 0); err != nil {
				return OpenResponse{}, err
			}
			continue
		}

		respBody, readErr := readLimitedBody(resp.Body, controlResponseBodyLimit)
		_ = resp.Body.Close()
		reqCancel()
		if readErr != nil {
			if !isRetryableResponseReadError(readErr) || retryCtx.Err() != nil {
				return OpenResponse{}, fmt.Errorf("read open session response: %w", readErr)
			}
			log.WithFields(log.Fields{
				"name":    c.clientName(),
				"server":  c.serverLogURL(),
				"attempt": attempt,
			}).WithError(readErr).Warn("httptun client open session response interrupted, retrying")
			if err := c.waitRetry(retryCtx, attempt, 0); err != nil {
				return OpenResponse{}, err
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			retryableStatus := isRetryableStatus(resp.StatusCode) || isInFlightConflict(resp.StatusCode, string(respBody))
			if retryableStatus && retryCtx.Err() == nil {
				log.WithFields(log.Fields{
					"name":        c.clientName(),
					"server":      c.serverLogURL(),
					"status_code": resp.StatusCode,
					"attempt":     attempt,
				}).Warn("httptun client open session got retryable status, retrying")
				if err := c.waitRetry(retryCtx, attempt, parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())); err != nil {
					return OpenResponse{}, err
				}
				continue
			}
			log.WithFields(log.Fields{
				"name":        c.clientName(),
				"server":      c.serverLogURL(),
				"status_code": resp.StatusCode,
			}).Warn("httptun client open session rejected")
			return OpenResponse{}, &httpStatusError{Op: "open session", StatusCode: resp.StatusCode, Body: string(respBody)}
		}

		var opened OpenResponse
		if err := json.Unmarshal(respBody, &opened); err != nil {
			return OpenResponse{}, err
		}
		log.WithFields(log.Fields{
			"name":           c.clientName(),
			"session_id":     opened.SessionID,
			"mode":           opened.Mode,
			"max_frame_size": opened.MaxFrameSize,
		}).Debug("httptun client session opened")
		return opened, nil
	}

}

func (c *Client) runUpload(ctx context.Context, sid string, localConn net.Conn, maxFrameSize int) error {
	pr, pw := io.Pipe()
	log.WithFields(log.Fields{"name": c.clientName(), "session_id": sid}).Info("httptun client upload stream started")
	seenFirstLocalPayload := false

	writeErrCh := make(chan error, 1)
	go func() {
		defer pw.Close()
		buf := make([]byte, maxFrameSize)
		for {
			n, err := localConn.Read(buf)
			if n > 0 {
				if !seenFirstLocalPayload {
					seenFirstLocalPayload = true
					log.WithFields(log.Fields{
						"name":          c.clientName(),
						"session_id":    sid,
						"payload_bytes": n,
					}).Info("httptun client read first local payload")
				}
				if wErr := WriteFrame(pw, FrameData, buf[:n], maxFrameSize); wErr != nil {
					writeErrCh <- wErr
					return
				}
			}
			if err != nil {
				if err == io.EOF {
					_ = WriteFrame(pw, FrameFIN, nil, maxFrameSize)
					writeErrCh <- nil
					return
				}
				_ = WriteFrame(pw, FrameRST, nil, maxFrameSize)
				writeErrCh <- err
				return
			}
		}
	}()

	uploadURL := c.endpoint("/v1/upload/" + sid)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, pr)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	c.addAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	writeErr := <-writeErrCh
	if writeErr != nil {
		return writeErr
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := readLimitedBody(resp.Body, errorResponseBodyLimit)
		return &httpStatusError{Op: "upload", StatusCode: resp.StatusCode, Body: string(body)}
	}
	if !seenFirstLocalPayload {
		log.WithFields(log.Fields{"name": c.clientName(), "session_id": sid}).Warn("httptun client upload ended without local payload")
	}
	return nil
}

func (c *Client) runDownload(ctx context.Context, sid string, localConn net.Conn, maxFrameSize int) error {
	log.WithFields(log.Fields{"name": c.clientName(), "session_id": sid}).Info("httptun client download stream started")
	downloadURL := c.endpoint("/v1/download/" + sid)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	c.addAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := readLimitedBody(resp.Body, errorResponseBodyLimit)
		return &httpStatusError{Op: "download", StatusCode: resp.StatusCode, Body: string(body)}
	}

	for {
		frame, err := ReadFrame(resp.Body, maxFrameSize)
		if err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}

		switch frame.Type {
		case FrameData:
			if _, err := localConn.Write(frame.Payload); err != nil {
				return err
			}
		case FrameFIN:
			if tcpConn, ok := localConn.(*net.TCPConn); ok {
				_ = tcpConn.CloseWrite()
			}
			return nil
		case FrameRST:
			return fmt.Errorf("download reset")
		case FramePing:
			continue
		default:
			return fmt.Errorf("unsupported frame type %d", frame.Type)
		}
	}
}

func (c *Client) runUploadPacket(ctx context.Context, sid string, localConn net.Conn, maxFrameSize int) error {
	buf := make([]byte, maxFrameSize)
	seq := 0
	for {
		n, err := localConn.Read(buf)
		if n > 0 {
			var body bytes.Buffer
			if wErr := WriteFrame(&body, FrameData, buf[:n], maxFrameSize); wErr != nil {
				return wErr
			}
			seq++
			if err := c.doPacketUploadRequest(ctx, sid, seq, body.Bytes(), newPacketRequestID()); err != nil {
				return err
			}
		}
		if err != nil {
			if err == io.EOF {
				var fin bytes.Buffer
				if wErr := WriteFrame(&fin, FrameFIN, nil, maxFrameSize); wErr != nil {
					return wErr
				}
				if err := c.doPacketUploadRequest(ctx, sid, seq+1, fin.Bytes(), newPacketRequestID()); err != nil {
					return err
				}
				return nil
			}
			return err
		}
	}
}

func (c *Client) doPacketUploadRequest(ctx context.Context, sid string, seq int, payload []byte, reqID string) error {
	retryCtx, cancel := context.WithTimeout(ctx, c.retryWindow())
	defer cancel()
	url := c.endpoint(fmt.Sprintf("/v1/upload/%s?seq=%d&req_id=%s", sid, seq, url.QueryEscape(reqID)))
	for attempt := 1; ; attempt++ {
		reqCtx, reqCancel := context.WithTimeout(retryCtx, c.requestTimeout())
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(payload))
		if err != nil {
			reqCancel()
			return err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		c.addAuth(req)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			reqCancel()
			if !isRetryableRequestError(err) || retryCtx.Err() != nil {
				return err
			}
			log.WithFields(log.Fields{
				"name":       c.clientName(),
				"session_id": sid,
				"seq":        seq,
				"req_id":     reqID,
				"attempt":    attempt,
			}).WithError(err).Warn("httptun client packet upload request failed, retrying")
			if err := c.waitRetry(retryCtx, attempt, 0); err != nil {
				return err
			}
			continue
		}

		respBody, _ := readLimitedBody(resp.Body, errorResponseBodyLimit)
		_ = resp.Body.Close()
		reqCancel()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		if (!isRetryableStatus(resp.StatusCode) && !isInFlightConflict(resp.StatusCode, string(respBody))) || retryCtx.Err() != nil {
			return &httpStatusError{Op: "packet upload", StatusCode: resp.StatusCode, Body: string(respBody)}
		}
		log.WithFields(log.Fields{
			"name":        c.clientName(),
			"session_id":  sid,
			"seq":         seq,
			"req_id":      reqID,
			"status_code": resp.StatusCode,
			"attempt":     attempt,
		}).Warn("httptun client packet upload got retryable status, retrying")
		if err := c.waitRetry(retryCtx, attempt, parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())); err != nil {
			return err
		}
	}

}

func newPacketRequestID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err == nil {
		return hex.EncodeToString(id[:])
	}
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func (c *Client) runDownloadPacket(ctx context.Context, sid string, localConn net.Conn, maxFrameSize int) error {
	interval := c.cfg.PacketPollInterval
	maxInterval := c.cfg.PacketPollMaxInterval

	timer := time.NewTimer(0) // fire immediately on first iteration
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}

		reqID := newPacketRequestID()
		gotData := false
		deliveredBytes := 0
		bodyRetryCtx, bodyCancel := context.WithTimeout(ctx, c.retryWindow())
		for bodyAttempt := 1; ; bodyAttempt++ {
			resp, err := c.doPacketDownloadRequest(ctx, sid, reqID)
			if err != nil {
				bodyCancel()
				return err
			}

			remainingSkip := deliveredBytes
			retryBody := false
			var readErr error
			for {
				frame, err := ReadFrame(resp.Body, maxFrameSize)
				if err != nil {
					if err == io.EOF {
						break
					}
					retryBody = true
					readErr = err
					break
				}
				switch frame.Type {
				case FrameData:
					payload := frame.Payload
					if remainingSkip >= len(payload) {
						remainingSkip -= len(payload)
						continue
					}
					if remainingSkip > 0 {
						payload = payload[remainingSkip:]
						remainingSkip = 0
					}
					if len(payload) == 0 {
						continue
					}
					gotData = true
					if _, err := localConn.Write(payload); err != nil {
						_ = resp.Body.Close()
						bodyCancel()
						return err
					}
					deliveredBytes += len(payload)
				case FrameFIN:
					_ = resp.Body.Close()
					bodyCancel()
					if tcpConn, ok := localConn.(*net.TCPConn); ok {
						_ = tcpConn.CloseWrite()
					}
					return nil
				}
			}
			_ = resp.Body.Close()
			if !retryBody {
				bodyCancel()
				break
			}
			if !isRetryableResponseReadError(readErr) || bodyRetryCtx.Err() != nil {
				bodyCancel()
				return readErr
			}
			log.WithFields(log.Fields{
				"name":            c.clientName(),
				"session_id":      sid,
				"req_id":          reqID,
				"body_retry":      bodyAttempt,
				"delivered_bytes": deliveredBytes,
			}).WithError(readErr).Warn("httptun client packet download body interrupted, retrying same request id")
			if err := c.waitRetry(bodyRetryCtx, bodyAttempt, 0); err != nil {
				bodyCancel()
				return err
			}
		}

		// Adaptive back-off: reset to base interval when data arrived,
		// otherwise double up to the configured maximum. This reduces the
		// HTTP request rate seen by upstream proxies (e.g. Cloudflare)
		// during idle periods while keeping low latency when traffic is active.
		if gotData {
			interval = c.cfg.PacketPollInterval
		} else {
			interval *= 2
			if interval > maxInterval {
				interval = maxInterval
			}
		}
		timer.Reset(interval)
	}
}

func isRetryableResponseReadError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	return isRetryableRequestError(err)
}

func (c *Client) doPacketDownloadRequest(ctx context.Context, sid, reqID string) (*http.Response, error) {
	retryCtx, cancel := context.WithTimeout(ctx, c.retryWindow())
	url := c.endpoint("/v1/download/" + sid + "?packet=1&req_id=" + url.QueryEscape(reqID))
	for attempt := 1; ; attempt++ {
		reqCtx, reqCancel := context.WithTimeout(retryCtx, c.requestTimeout())
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
		if err != nil {
			reqCancel()
			cancel()
			return nil, err
		}
		c.addAuth(req)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			reqCancel()
			if !isRetryableRequestError(err) || retryCtx.Err() != nil {
				cancel()
				return nil, err
			}
			log.WithFields(log.Fields{
				"name":       c.clientName(),
				"session_id": sid,
				"req_id":     reqID,
				"attempt":    attempt,
			}).WithError(err).Warn("httptun client packet download request failed, retrying")
			if err := c.waitRetry(retryCtx, attempt, 0); err != nil {
				cancel()
				return nil, err
			}
			continue
		}

		if resp.StatusCode == http.StatusOK {
			resp.Body = &cancelReadCloser{ReadCloser: resp.Body, cancel: func() { reqCancel(); cancel() }}
			return resp, nil
		}
		respBody, _ := readLimitedBody(resp.Body, errorResponseBodyLimit)
		_ = resp.Body.Close()
		reqCancel()
		if (!isRetryableStatus(resp.StatusCode) && !isInFlightConflict(resp.StatusCode, string(respBody))) || retryCtx.Err() != nil {
			cancel()
			return nil, &httpStatusError{Op: "packet download", StatusCode: resp.StatusCode, Body: string(respBody)}
		}
		log.WithFields(log.Fields{
			"name":        c.clientName(),
			"session_id":  sid,
			"req_id":      reqID,
			"status_code": resp.StatusCode,
			"attempt":     attempt,
		}).Warn("httptun client packet download got retryable status, retrying")
		if err := c.waitRetry(retryCtx, attempt, parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())); err != nil {
			cancel()
			return nil, err
		}
	}

}

func (c *Client) waitRetry(ctx context.Context, attempt int, retryAfter time.Duration) error {
	backoff := c.cfg.RetryInitialBackoff
	if backoff <= 0 {
		backoff = defaultRequestRetryBackoff
	}
	maxBackoff := c.cfg.RetryMaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = maxRequestRetryBackoff
	}
	for i := 1; i < attempt; i++ {
		backoff *= 2
		if backoff >= maxBackoff {
			backoff = maxBackoff
			break
		}
	}
	if retryAfter > 0 {
		backoff = retryAfter
	} else if n, err := rand.Int(rand.Reader, big.NewInt(int64(backoff)+1)); err == nil {
		backoff = time.Duration(n.Int64())
	}
	t := time.NewTimer(backoff)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) retryWindow() time.Duration {
	if c.cfg.RetryWindow > 0 {
		return c.cfg.RetryWindow
	}
	return 60 * time.Second
}

func (c *Client) requestTimeout() time.Duration {
	if c.cfg.RequestTimeout > 0 {
		return c.cfg.RequestTimeout
	}
	return 20 * time.Second
}

type cancelReadCloser struct {
	io.ReadCloser
	cancel func()
}

func (r *cancelReadCloser) Close() error {
	err := r.ReadCloser.Close()
	r.cancel()
	return err
}

func parseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if seconds, err := time.ParseDuration(raw + "s"); err == nil {
		return seconds
	}
	if at, err := http.ParseTime(raw); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return 0
}

func isRetryableRequestError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return true
		}
		if netErr.Temporary() {
			return true
		}
	}
	var h3Err *http3.Error
	if errors.As(err, &h3Err) {
		return true
	}
	var quicStreamErr *quic.StreamError
	if errors.As(err, &quicStreamErr) {
		return true
	}
	var quicTransportErr *quic.TransportError
	if errors.As(err, &quicTransportErr) {
		return true
	}
	var quicApplicationErr *quic.ApplicationError
	if errors.As(err, &quicApplicationErr) {
		return true
	}
	var quicResetErr *quic.StatelessResetError
	if errors.As(err, &quicResetErr) {
		return true
	}
	errText := strings.ToLower(err.Error())
	if strings.Contains(errText, "connection reset") || strings.Contains(errText, "broken pipe") ||
		strings.Contains(errText, "server closed") || strings.Contains(errText, "no recent network activity") {
		return true
	}
	return false
}

func isRetryableStatus(status int) bool {
	switch status {
	case 408, 425, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524, 525, 526:
		return true
	default:
		return false
	}
}

func isInFlightConflict(statusCode int, body string) bool {
	if statusCode != http.StatusConflict {
		return false
	}
	body = strings.ToLower(strings.TrimSpace(body))
	return strings.Contains(body, "in-flight")
}

func (c *Client) closeSession(ctx context.Context, sid, reason string) {
	closeCtx, cancel := context.WithTimeout(ctx, c.requestTimeout())
	defer cancel()
	body, _ := json.Marshal(closeRequest{Reason: reason})
	req, err := http.NewRequestWithContext(closeCtx, http.MethodPost, c.endpoint("/v1/close/"+sid), bytes.NewReader(body))
	if err != nil {
		log.WithFields(log.Fields{"name": c.clientName(), "session_id": sid, "reason": reason}).WithError(err).Debug("httptun client build close session request failed")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	c.addAuth(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		log.WithFields(log.Fields{"name": c.clientName(), "session_id": sid, "reason": reason}).WithError(err).Debug("httptun client close session request failed")
		return
	}
	if resp.StatusCode != http.StatusOK {
		log.WithFields(log.Fields{
			"name":        c.clientName(),
			"session_id":  sid,
			"reason":      reason,
			"status_code": resp.StatusCode,
		}).Debug("httptun client close session returned non-200")
	}
	_ = resp.Body.Close()
}

func (c *Client) endpoint(path string) string {
	base := strings.TrimRight(c.cfg.ServerURL, "/")
	tunnelPath := "/" + strings.Trim(strings.TrimPrefix(c.cfg.TunnelPath, "/"), "/")
	return base + tunnelPath + path
}

func validateServerURL(raw string) error {
	if raw != strings.TrimSpace(raw) {
		return fmt.Errorf("must not have leading or trailing whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q (want http/https)", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("host is required")
	}
	if u.User != nil {
		return fmt.Errorf("userinfo is not allowed; use auth token")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return fmt.Errorf("query parameters are not allowed")
	}
	if u.Fragment != "" {
		return fmt.Errorf("fragments are not allowed")
	}
	return nil
}

func (c *Client) serverLogURL() string {
	u, err := url.Parse(c.cfg.ServerURL)
	if err != nil || u.Host == "" {
		return "invalid"
	}
	return u.Scheme + "://" + u.Host
}

func readLimitedBody(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return body, err
	}
	if int64(len(body)) > limit {
		return body[:limit], fmt.Errorf("response body exceeds %d bytes", limit)
	}
	return body, nil
}

func (c *Client) addAuth(req *http.Request) {
	if strings.TrimSpace(c.cfg.AuthToken) != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.AuthToken)
	}
	// Add User-Agent to avoid being flagged as anomalous client
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; pnet-httptun/1.0)")
}

func (c *Client) clientName() string {
	if strings.TrimSpace(c.cfg.Name) == "" {
		return "unnamed"
	}
	return c.cfg.Name
}

func (c *Client) sessionRequestMode() string {
	mode := strings.ToLower(strings.TrimSpace(c.cfg.Mode))
	if mode == "auto" && c.preferPacket.Load() {
		return "packet"
	}
	if mode == "" {
		return "auto"
	}
	return mode
}

func (c *Client) maybePreferPacket(actualMode string, err error) {
	if strings.ToLower(strings.TrimSpace(c.cfg.Mode)) != "auto" {
		return
	}
	if strings.ToLower(strings.TrimSpace(actualMode)) != "stream" {
		return
	}
	if !shouldSwitchToPacket(err) {
		return
	}
	if c.preferPacket.CompareAndSwap(false, true) {
		log.WithFields(log.Fields{
			"name":  c.clientName(),
			"error": err.Error(),
		}).Warn("httptun client auto mode switched preferred transport to packet after stream failure")
	}
}

func shouldSwitchToPacket(err error) bool {
	if err == nil {
		return false
	}
	var hsErr *httpStatusError
	if errors.As(err, &hsErr) {
		return isPacketPreferredStatus(hsErr.StatusCode)
	}
	return isRetryableRequestError(err)
}

func isPacketPreferredStatus(status int) bool {
	switch status {
	case 408, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524, 525, 526:
		return true
	default:
		return false
	}
}
