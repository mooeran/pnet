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

	log "github.com/sirupsen/logrus"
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
	DialTimeout       time.Duration
	RequestTimeout    time.Duration
	MaxFrameSize      int
	MaxUploadSize     int
}

type clientRequests struct {
	cfg        ClientConfig
	httpClient *http.Client
}

type Client struct {
	clientRequests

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
	return &Client{clientRequests: clientRequests{cfg: cfg, httpClient: h}}, nil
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
				if err := c.tunnelConn(ctx, local); err != nil && ctx.Err() == nil {
					log.WithField("name", c.cfg.Name).WithError(err).Debug("httptun client session ended")
				}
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

func (c *Client) tunnelConn(parent context.Context, local net.Conn) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer local.Close()
	stop := context.AfterFunc(ctx, func() { _ = local.Close() })
	defer stop()

	requests := c.clientRequests
	openCtx := ctx
	transport, _ := c.httpClient.Transport.(*adaptiveHTTPTransport)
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
	resp, err := c.post(ctx, "/open", "application/json", body)
	if err != nil {
		return clientSession{}, fmt.Errorf("open request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return clientSession{}, fmt.Errorf("open status %d", resp.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, controlBodyLimit+1))
	var opened OpenResponse
	if err != nil || len(payload) > controlBodyLimit || json.Unmarshal(payload, &opened) != nil {
		return clientSession{}, fmt.Errorf("invalid open response")
	}
	id, idErr := tokenEncoding.DecodeString(opened.SessionID)
	secret, secretErr := tokenEncoding.DecodeString(opened.SessionSecret)
	token, tokenErr := tokenEncoding.DecodeString(opened.DownToken)
	if idErr != nil || len(id) != 16 || tokenEncoding.EncodeToString(id) != opened.SessionID || secretErr != nil || len(secret) != secretSize {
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
	}

	token := x.token
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint("/down/"+x.id+"/"+token), nil)
		if err != nil {
			return fmt.Errorf("invalid download endpoint")
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			// url.Error embeds the one-time token in the request URL.
			return fmt.Errorf("download request failed")
		}
		next, err := receiveDownload(resp, local, x.downFrameSize, onFrame)
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		if next == "" {
			return closeWrite(local)
		}
		token = next
	}
}

func receiveDownload(resp *http.Response, local net.Conn, maxFrame int, onFrame func(FrameType)) (string, error) {
	if resp.StatusCode != http.StatusOK {
		return "", &sessionStatusError{"download", resp.StatusCode}
	}
	_, err := readFrame(resp.Body, maxFrame, FramePing)
	if err != nil {
		return "", fmt.Errorf("missing initial download PING: %w", err)
	}
	onFrame(FramePing)
	for {
		frame, err := readFrame(resp.Body, maxFrame, FrameData, FramePing, FrameFIN, FrameRotate, FrameRST)
		if err != nil {
			return "", fmt.Errorf("download frame failed: %w", err)
		}
		onFrame(frame.Type)
		switch frame.Type {
		case FrameData:
			if err := local.SetWriteDeadline(time.Now().Add(frameWriteTimeout)); err != nil {
				return "", err
			}
			if err := writeAll(local, frame.Payload); err != nil {
				return "", fmt.Errorf("write local download: %w", err)
			}
		case FramePing:
		case FrameRST:
			return "", fmt.Errorf("download reset")
		case FrameFIN, FrameRotate:
			if !bodyEnded(resp.Body) {
				return "", fmt.Errorf("download did not end cleanly after terminal frame")
			}
			return tokenEncoding.EncodeToString(frame.Payload), nil
		}
	}
}
