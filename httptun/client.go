package httptun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type ClientConfig struct {
	Name   string
	Listen string
	// ListenFunc defaults to net.Listen with network "tcp".
	ListenFunc        func(addr string) (net.Listener, error)
	ServerURL         string
	TunnelPath        string
	Target            string
	AuthToken         string
	EnableHTTP3       *bool
	ConnectionSharing string
	Socks5Proxy       string
	EdgePrefer        bool
	EdgeIPs           []string
	EdgeFeedback      string
	SessionStats      SessionStatsConfig
	DialTimeout       time.Duration
	RequestTimeout    time.Duration
	MaxFrameSize      int
	MaxUploadSize     int
}

type clientRequests struct {
	cfg         ClientConfig
	httpClient  *http.Client
	observation *sessionObservation
}

type Client struct {
	clientRequests
	reporter *sessionReporter

	mu       sync.Mutex
	listener net.Listener
	cancel   context.CancelFunc
	closed   bool
	wg       sync.WaitGroup
}

type clientSession struct {
	id            string
	secret        []byte
	token         string
	upFrameSize   int
	downFrameSize int
	uploadSize    int
	coalesce      time.Duration
	downSilence   time.Duration
	rotateGrace   time.Duration
}

func NewClient(cfg ClientConfig) (*Client, error) {
	if strings.TrimSpace(cfg.Listen) == "" {
		return nil, fmt.Errorf("listen is required")
	}
	if cfg.ListenFunc == nil {
		cfg.ListenFunc = func(addr string) (net.Listener, error) {
			return net.Listen("tcp", addr)
		}
	}
	if err := validateServerURL(cfg.ServerURL); err != nil {
		return nil, fmt.Errorf("server url: %w", err)
	}
	if tunnelBasePath(cfg.TunnelPath) == "/" || strings.TrimSpace(cfg.Target) == "" {
		return nil, fmt.Errorf("tunnel path and target are required")
	}
	if err := setSizeDefaults(&cfg.MaxFrameSize, &cfg.MaxUploadSize); err != nil {
		return nil, err
	}
	if err := cfg.SessionStats.setDefaults(); err != nil {
		return nil, err
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 20 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 8 * time.Second
	}
	switch cfg.ConnectionSharing {
	case "":
		cfg.ConnectionSharing = "session"
	case "session", "shared":
	default:
		return nil, fmt.Errorf("connection_sharing must be session or shared")
	}
	h, err := newHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	reporter := newSessionReporter("client", cfg.SessionStats)
	if transport, ok := h.Transport.(*adaptiveHTTPTransport); ok {
		transport.feedback = newEdgeFeedback(cfg.EdgeFeedback, transport.edge != nil && transport.sessionMode, reporter.instance)
		if transport.edge != nil {
			transport.edge.feedback = transport.feedback
		}
	}
	return &Client{
		clientRequests: clientRequests{cfg: cfg, httpClient: h},
		reporter:       reporter,
	}, nil
}

func (c *Client) Start(parent context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.listener != nil {
		return fmt.Errorf("httptun client has already been started or closed")
	}
	ln, err := c.cfg.ListenFunc(c.cfg.Listen)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	c.listener, c.cancel = ln, cancel
	if transport, ok := c.httpClient.Transport.(*adaptiveHTTPTransport); ok {
		transport.startEdge(ctx)
		if transport.feedback != nil {
			c.wg.Go(func() { transport.feedback.run(ctx) })
		}
	}
	if c.cfg.SessionStats.Enabled {
		c.wg.Go(func() { c.reporter.run(ctx) })
	}
	closeListener := func() { _ = ln.Close() }
	stop := watch(ctx, closeListener)
	c.wg.Go(func() {
		defer func() {
			// An Accept error also ends the listener's lifetime. Join the
			// close before leaving the wait group so Close can safely rebind.
			cancel()
			if stop() {
				closeListener()
			}
		}()
		for {
			local, err := ln.Accept()
			if err != nil {
				return
			}
			c.wg.Go(func() {
				defer local.Close()
				_ = c.tunnelConn(ctx, local)
			})
		}
	})
	return nil
}

func (c *Client) ListenAddr() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.listener == nil {
		return ""
	}
	return c.listener.Addr().String()
}

// LogInstance identifies this client in session and edge logs.
func (c *Client) LogInstance() uint64 { return c.reporter.instance }

func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	if c.cancel != nil {
		c.cancel()
		c.listener = nil
	}
	c.mu.Unlock()
	transport, ok := c.httpClient.Transport.(*adaptiveHTTPTransport)
	if ok {
		transport.stopProbe()
	}
	c.wg.Wait()
	if ok {
		transport.Close()
	} else {
		c.httpClient.CloseIdleConnections()
	}
}

func (c *Client) tunnelConn(parent context.Context, local net.Conn) (result error) {
	observation := c.reporter.begin()
	transport, _ := c.httpClient.Transport.(*adaptiveHTTPTransport)
	defer func() {
		cause := sessionCause{stage: "session", kind: endNormal}
		if parent.Err() != nil {
			cause.kind = endStopped
		} else if result != nil {
			cause.kind, cause.reason = classifyHTTPError(result)
		}
		observation.seal(cause)
		if snap, ok := observation.report(); ok && transport != nil {
			transport.feedback.record(snap)
		}
	}()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer local.Close()
	stop := context.AfterFunc(ctx, func() { _ = local.Close() })
	defer stop()

	requests := c.clientRequests
	requests.observation = observation
	ctx = context.WithValue(ctx, observationKey{}, observation)
	openCtx := ctx
	if transport != nil && transport.edge != nil {
		edge := transport.edge
		edge.mu.Lock()
		edge.active++
		edge.mu.Unlock()
		defer func() {
			edge.mu.Lock()
			edge.active--
			edge.mu.Unlock()
		}()
	}
	if c.cfg.ConnectionSharing == "session" {
		client, closeConn, err := transport.newSessionClient(ctx, cancel, c.cfg)
		if err != nil {
			return fmt.Errorf("connect session: %w", err)
		}
		defer closeConn()
		requests.httpClient = client
	} else if transport != nil && transport.edge != nil {
		if !transport.edge.newSession().ip.IsValid() {
			// Starting the scan can produce a result before /open dials.
			openCtx = context.WithValue(ctx, sharedDNSKey{}, true)
		}
	}

	x, err := requests.open(openCtx)
	if err != nil {
		return err
	}

	done := make(chan error, 2)
	go func() { done <- requests.upload(ctx, local, x) }()
	go func() { done <- requests.download(ctx, local, x) }()
	var failure error
	missing := false
	for range 2 {
		err := <-done
		var status *sessionStatusError
		missing = missing || errors.As(err, &status) && status.status == http.StatusNotFound
		if err != nil && failure == nil {
			failure = err
			cancel()
			_ = local.Close()
		}
	}
	if failure != nil && !missing {
		requests.closeSession(x)
	} else if failure == nil {
		observation.failure(ctx, "session", endNormal, "")
	}
	return failure
}

func (c *clientRequests) endpoint(path string) string {
	return strings.TrimRight(c.cfg.ServerURL, "/") + tunnelBasePath(c.cfg.TunnelPath) + path
}

func (c *clientRequests) post(ctx context.Context, path, contentType string, body []byte) (*http.Response, error) {
	return c.postBody(ctx, path, contentType, bytes.NewReader(body), len(body))
}

func (c *clientRequests) postBody(ctx context.Context, path, contentType string, body io.Reader, size int) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(path), body)
	if err != nil {
		return nil, fmt.Errorf("invalid POST endpoint")
	}
	req.GetBody = nil // Each POST can change session state.
	req.ContentLength = int64(size)
	req.Header.Set("Content-Type", contentType)
	return c.httpClient.Do(req)
}

func (c *clientRequests) open(parent context.Context) (clientSession, error) {
	ctx, cancel := context.WithTimeout(parent, c.cfg.RequestTimeout)
	defer cancel()
	body, err := json.Marshal(OpenRequest{AuthToken: c.cfg.AuthToken, Target: c.cfg.Target})
	if err != nil {
		return clientSession{}, err
	}
	ctx, trace := c.traceRequest(ctx)
	resp, err := c.post(ctx, "/open", "application/json", body)
	route := c.response(trace, opOpen, resp)
	if err != nil {
		c.observation.httpFailure(parent, "open_headers", err, route)
		return clientSession{}, fmt.Errorf("open request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		c.observation.failure(parent, "open_status", endHTTPStatus, "")
		return clientSession{}, fmt.Errorf("open status %d", resp.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, controlBodyLimit+1))
	var opened OpenResponse
	if err != nil || len(payload) > controlBodyLimit || json.Unmarshal(payload, &opened) != nil {
		if err != nil {
			c.observation.httpFailure(parent, "open_body", err, route)
		} else {
			c.observation.failure(parent, "open_body", endProtocol, "invalid_open_response")
		}
		return clientSession{}, fmt.Errorf("invalid open response")
	}
	id, idErr := tokenEncoding.DecodeString(opened.SessionID)
	secret, secretErr := tokenEncoding.DecodeString(opened.SessionSecret)
	token, tokenErr := tokenEncoding.DecodeString(opened.DownToken)
	validID := idErr == nil && len(id) == 16 && tokenEncoding.EncodeToString(id) == opened.SessionID
	if validID {
		c.observation.setID(opened.SessionID)
	}
	if !validID || secretErr != nil || len(secret) != secretSize {
		c.observation.failure(parent, "open_body", endProtocol, "invalid_open_credentials")
		return clientSession{}, fmt.Errorf("invalid open credentials")
	}
	x := clientSession{id: opened.SessionID, secret: secret, token: opened.DownToken}
	const maxTimingMS = math.MaxInt64 / int64(time.Millisecond) / 4
	if tokenErr != nil || len(token) != downTokenSize || tokenEncoding.EncodeToString(token) != opened.DownToken ||
		opened.MaxFrameSize < 1 || opened.MaxFrameSize > maxFrameSizeLimit ||
		opened.MaxUploadSize < minUploadSize || opened.MaxUploadSize > maxUploadSize ||
		opened.CoalesceMS < 1 || opened.CoalesceMS > 1000 ||
		opened.PingIntervalMS < 1 || opened.PingIntervalMS > maxTimingMS ||
		opened.RotateGraceMS < 1 || opened.RotateGraceMS > maxTimingMS {
		c.observation.failure(parent, "open_body", endProtocol, "invalid_open_parameters")
		c.closeSession(x)
		return clientSession{}, fmt.Errorf("invalid open parameters")
	}
	x.upFrameSize = min(c.cfg.MaxFrameSize, opened.MaxFrameSize)
	x.downFrameSize = opened.MaxFrameSize
	x.uploadSize = min(c.cfg.MaxUploadSize, opened.MaxUploadSize)
	x.coalesce = time.Duration(opened.CoalesceMS) * time.Millisecond
	x.downSilence = 3 * time.Duration(opened.PingIntervalMS) * time.Millisecond
	x.rotateGrace = time.Duration(opened.RotateGraceMS) * time.Millisecond
	return x, nil
}

const closeSessionTimeout = 3 * time.Second

type sessionStatusError struct {
	direction string
	status    int
}

func (e *sessionStatusError) Error() string {
	return fmt.Sprintf("%s status %d", e.direction, e.status)
}

func (c *clientRequests) closeSession(x clientSession) {
	ctx, cancel := context.WithTimeout(context.Background(), closeSessionTimeout)
	defer cancel()
	body := appendFrame(nil, FrameAuth, x.secret)
	body = appendFrame(body, FrameRST, nil)
	resp, err := c.post(ctx, "/close/"+x.id, "application/octet-stream", body)
	if err == nil {
		c.observation.status(opClose, resp.StatusCode)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, controlBodyLimit))
		_ = resp.Body.Close()
	}
}

func (c *clientRequests) download(parent context.Context, local net.Conn, x clientSession) (err error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	timedOut := make(chan struct{})
	timer := time.AfterFunc(x.downSilence, func() {
		defer close(timedOut)
		c.observation.failure(parent, "down_watchdog", endTimeout, "no_complete_frame")
		cancel()
		_ = local.Close()
	})
	defer func() {
		if !timer.Stop() {
			<-timedOut
			if err == nil {
				err = fmt.Errorf("download watchdog expired")
			} else {
				err = fmt.Errorf("download watchdog expired: %w", err)
			}
		}
	}()
	onFrame := func(typ FrameType) {
		wait := x.downSilence
		if typ == FrameRotate {
			wait += x.rotateGrace
		}
		if timer.Stop() {
			timer.Reset(wait)
		}
		c.observation.frame(typ)
		if typ == FrameRotate {
			c.observation.rotation(rotateStart)
			c.observation.rotation(rotateFrame)
		}
	}

	token := x.token
	for {
		c.observation.rotation(rotateNext)
		reqCtx, trace := c.traceRequest(ctx)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.endpoint("/down/"+x.id+"/"+token), nil)
		if err != nil {
			c.observation.failure(ctx, "down_request", endProtocol, "invalid_endpoint")
			return fmt.Errorf("invalid download endpoint")
		}
		resp, err := c.httpClient.Do(req)
		route := c.response(trace, opDown, resp)
		if err != nil {
			// url.Error embeds the one-time token in the request URL.
			c.observation.httpFailure(ctx, "down_headers", err, route)
			return fmt.Errorf("download request failed")
		}
		c.observation.rotation(rotateHeaders)
		next, err := c.receiveDownload(ctx, resp, route, local, x.downFrameSize, onFrame)
		c.observation.endDown()
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		if next == "" {
			c.observation.finishDownload()
			err := closeWrite(local)
			if err != nil {
				c.observation.failure(ctx, "down_local_fin", endLocal, ioReason(err))
			}
			return err
		}
		token = next
	}
}

func (c *clientRequests) receiveDownload(ctx context.Context, resp *http.Response, route observedRoute, local net.Conn, maxFrame int, onFrame func(FrameType)) (string, error) {
	observation := c.observation
	if resp.StatusCode != http.StatusOK {
		observation.failure(ctx, "down_status", endHTTPStatus, "")
		return "", &sessionStatusError{"download", resp.StatusCode}
	}
	_, err := readFrame(resp.Body, maxFrame, FramePing)
	if err != nil {
		observation.httpFailure(ctx, "down_first_ping", err, route)
		return "", fmt.Errorf("missing initial download PING: %w", err)
	}
	onFrame(FramePing)
	observation.downPing()
	observation.rotation(rotatePing)
	for {
		frame, err := readFrame(resp.Body, maxFrame, FrameData, FramePing, FrameFIN, FrameRotate, FrameRST)
		if err != nil {
			observation.httpFailure(ctx, "down_frame", err, route)
			return "", fmt.Errorf("download frame failed: %w", err)
		}
		onFrame(frame.Type)
		switch frame.Type {
		case FrameData:
			observation.localWriting(true)
			if err := local.SetWriteDeadline(time.Now().Add(frameWriteTimeout)); err != nil {
				observation.failure(ctx, "down_local_write", endLocal, ioReason(err))
				return "", err
			}
			if err := writeAll(local, frame.Payload); err != nil {
				observation.failure(ctx, "down_local_write", endLocal, ioReason(err))
				return "", fmt.Errorf("write local download: %w", err)
			}
			observation.localWriting(false)
			observation.data(opDown, len(frame.Payload))
		case FramePing:
		case FrameRST:
			observation.failure(ctx, "down_frame", endPeerReset, "reset_frame")
			return "", fmt.Errorf("download reset")
		case FrameFIN, FrameRotate:
			if err := bodyEndError(resp.Body); err != nil {
				stage := "down_fin_eof"
				if frame.Type == FrameRotate {
					stage = "down_rotate_eof"
				}
				observation.httpFailure(ctx, stage, err, route)
				return "", fmt.Errorf("download did not end cleanly after terminal frame")
			}
			if frame.Type == FrameRotate {
				observation.rotation(rotateEOF)
			}
			return tokenEncoding.EncodeToString(frame.Payload), nil
		}
	}
}
