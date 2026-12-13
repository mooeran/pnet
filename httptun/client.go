package httptun

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

type ClientConfig struct {
	Name           string
	Listen         string
	ServerURL      string
	TunnelPath     string
	Target         string
	AuthToken      string
	EnableHTTP3    *bool
	Socks5Proxy    string
	DialTimeout    time.Duration
	RequestTimeout time.Duration
	MaxFrameSize   int
	MaxUploadSize  int
}

type Client struct {
	cfg        ClientConfig
	httpClient *http.Client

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
	h, err := newHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Client{cfg: cfg, httpClient: h}, nil
}

func (c *Client) Start(parent context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.listener != nil {
		return fmt.Errorf("httptun client has already been started or closed")
	}
	ln, err := net.Listen("tcp", c.cfg.Listen)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	c.listener, c.cancel = ln, cancel
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	c.wg.Go(func() {
		defer stop()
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
	c.wg.Wait()
	c.httpClient.CloseIdleConnections()
}

func (c *Client) tunnelConn(parent context.Context, local net.Conn) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer local.Close()
	stop := context.AfterFunc(ctx, func() { _ = local.Close() })
	defer stop()

	x, err := c.open(ctx)
	if err != nil {
		return err
	}

	done := make(chan error, 2)
	go func() { done <- c.upload(ctx, local, x) }()
	go func() { done <- c.download(ctx, local, x) }()
	var failure error
	for range 2 {
		if err := <-done; err != nil && failure == nil {
			failure = err
			cancel()
			_ = local.Close()
			c.closeSession(x)
		}
	}
	return failure
}

func (c *Client) endpoint(path string) string {
	return strings.TrimRight(c.cfg.ServerURL, "/") + tunnelBasePath(c.cfg.TunnelPath) + path
}

func (c *Client) post(ctx context.Context, path, contentType string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(path), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("invalid POST endpoint")
	}
	req.GetBody = nil // Each POST can change session state.
	req.Header.Set("Content-Type", contentType)
	return c.httpClient.Do(req)
}

func (c *Client) open(parent context.Context) (clientSession, error) {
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

func (c *Client) closeSession(x clientSession) {
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.RequestTimeout)
	defer cancel()
	body := appendFrame(nil, FrameAuth, x.secret)
	body = appendFrame(body, FrameRST, nil)
	resp, err := c.post(ctx, "/close/"+x.id, "application/octet-stream", body)
	if err == nil {
		_ = resp.Body.Close()
	}
}

func (c *Client) upload(ctx context.Context, local net.Conn, x clientSession) error {
	auth := appendFrame(nil, FrameAuth, x.secret)
	body := make([]byte, len(auth), min(4096, x.uploadSize))
	copy(body, auth)
	buf := make([]byte, min(x.upFrameSize, x.uploadSize-len(auth)-HeaderSize))
	for seq := uint64(1); ; seq++ {
		body = body[:len(auth)]
		fin := false
		var batchUntil time.Time
		for space := x.uploadSize - len(body) - HeaderSize; space > 0; space = x.uploadSize - len(body) - HeaderSize {
			if !batchUntil.IsZero() && !time.Now().Before(batchUntil) {
				break
			}
			n, err := local.Read(buf[:min(len(buf), space)])
			if n > 0 {
				if batchUntil.IsZero() && err == nil {
					batchUntil = time.Now().Add(x.coalesce)
					if err := local.SetReadDeadline(batchUntil); err != nil {
						return err
					}
				}
				body = growBatch(body, HeaderSize+n, x.uploadSize)
				body = appendFrame(body, FrameData, buf[:n])
			}
			if err == io.EOF {
				fin = true
				break
			}
			if err != nil {
				if !batchUntil.IsZero() && errors.Is(err, os.ErrDeadlineExceeded) {
					break
				}
				return fmt.Errorf("read local upload: %w", err)
			}
		}
		if !batchUntil.IsZero() {
			if err := local.SetReadDeadline(time.Time{}); err != nil {
				return err
			}
		}
		finInBatch := fin && len(body)+HeaderSize <= x.uploadSize
		if finInBatch {
			body = appendFrame(growBatch(body, HeaderSize, x.uploadSize), FrameFIN, nil)
		}

		if err := c.sendUpload(ctx, x, seq, body); err != nil {
			return err
		}
		if finInBatch {
			return nil
		}
		if fin {
			body = appendFrame(body[:len(auth)], FrameFIN, nil)
			return c.sendUpload(ctx, x, seq+1, body)
		}
	}
}

func growBatch(body []byte, extra, limit int) []byte {
	if cap(body)-len(body) >= extra {
		return body
	}
	bigger := make([]byte, len(body), min(max(len(body)+extra, 2*cap(body)), limit))
	copy(bigger, body)
	return bigger
}

func (c *Client) sendUpload(parent context.Context, x clientSession, seq uint64, body []byte) error {
	ctx, cancel := context.WithTimeout(parent, c.cfg.RequestTimeout)
	defer cancel()
	resp, err := c.post(ctx, "/up/"+x.id+"/"+strconv.FormatUint(seq, 10), "application/octet-stream", body)
	if err != nil {
		return fmt.Errorf("upload request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upload status %d", resp.StatusCode)
	}
	ack, err := readFrame(resp.Body, 0, FrameACK)
	if err != nil || binary.BigEndian.Uint64(ack.Payload) != seq || !bodyEnded(resp.Body) {
		return fmt.Errorf("invalid upload ACK for sequence %d", seq)
	}
	return nil
}

func (c *Client) download(parent context.Context, local net.Conn, x clientSession) (err error) {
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
			err = fmt.Errorf("download watchdog expired")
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
		return "", fmt.Errorf("download status %d", resp.StatusCode)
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
