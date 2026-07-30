package httptun

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

type clientResumeState struct {
	mu                         sync.Mutex
	token                      string
	uploadAcked, downloadAcked int64
	requestID                  string
}

func (c *Client) runUploadV2(ctx context.Context, sid string, local net.Conn, chunkSize int, resume *clientResumeState) error {
	offset := int64(0)
	buf := make([]byte, min(chunkSize, c.cfg.ResumeBufferSize))
	for {
		n, readErr := local.Read(buf)
		if n > 0 {
			payload := append([]byte(nil), buf[:n]...)
			ack, err := c.uploadV2(ctx, sid, offset, payload, false, resume)
			if err != nil {
				return err
			}
			if ack < offset || ack > offset+int64(n) {
				return fmt.Errorf("invalid upload ack %d", ack)
			}
			offset = ack
			resume.mu.Lock()
			resume.uploadAcked = ack
			resume.mu.Unlock()
		}
		if readErr != nil {
			if readErr != io.EOF {
				return readErr
			}
			_, err := c.uploadV2(ctx, sid, offset, nil, true, resume)
			return err
		}
	}
}

func (c *Client) uploadV2(ctx context.Context, sid string, offset int64, payload []byte, fin bool, resume *clientResumeState) (int64, error) {
	startOffset := offset
	endOffset := offset + int64(len(payload))
	reqID := newPacketRequestID()
	retryCtx, cancel := context.WithTimeout(ctx, c.retryWindow())
	defer cancel()
	for attempt := 1; ; attempt++ {
		resume.mu.Lock()
		if resume.uploadAcked > offset {
			offset = resume.uploadAcked
		}
		resume.mu.Unlock()
		if offset < startOffset || offset > endOffset {
			return 0, fmt.Errorf("invalid resumed upload ack %d", offset)
		}
		remaining := payload[offset-startOffset:]
		endpoint := c.endpoint(fmt.Sprintf("/v2/upload/%s?offset=%d&req_id=%s", sid, offset, url.QueryEscape(reqID)))
		reqCtx, reqCancel := context.WithTimeout(retryCtx, c.requestTimeout())
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(remaining))
		if fin {
			req.Header.Set(headerFIN, "1")
		}
		c.addAuth(req)
		resp, err := c.httpClient.Do(req)
		if err != nil {
			reqCancel()
			if !isRetryableRequestError(err) || retryCtx.Err() != nil {
				return 0, err
			}
			if err := c.waitRetry(retryCtx, attempt, 0); err != nil {
				return 0, err
			}
			_ = c.resumeV2(retryCtx, sid, resume)
			continue
		}
		body, readErr := readLimitedBody(resp.Body, errorResponseBodyLimit)
		_ = resp.Body.Close()
		reqCancel()
		ack, ackErr := strconv.ParseInt(resp.Header.Get(headerAck), 10, 64)
		if ackErr != nil {
			if !isRetryableStatus(resp.StatusCode) {
				return 0, fmt.Errorf("missing upload ack")
			}
			ack = offset
		}
		if ack < offset || ack > endOffset {
			return 0, fmt.Errorf("invalid upload ack %d", ack)
		}
		resume.mu.Lock()
		if ack > resume.uploadAcked {
			resume.uploadAcked = ack
		}
		resume.mu.Unlock()
		offset = ack
		if resp.StatusCode == http.StatusOK {
			if readErr != nil {
				continue
			}
			if ack != endOffset {
				continue
			}
			return ack, nil
		}
		if resp.StatusCode == http.StatusConflict {
			return ack, fmt.Errorf("upload offset conflict: sent=%d expected=%d", offset, ack)
		}
		if !isRetryableStatus(resp.StatusCode) || retryCtx.Err() != nil {
			return ack, &httpStatusError{Op: "v2 upload", StatusCode: resp.StatusCode, Body: string(body)}
		}
		if ack == endOffset && !fin {
			return ack, nil
		}
		if err := c.waitRetry(retryCtx, attempt, parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())); err != nil {
			return 0, err
		}
	}
}

func (c *Client) runDownloadV2(ctx context.Context, sid string, local net.Conn, resume *clientResumeState) error {
	offset := int64(0)
	var failureSince time.Time
	failureAttempt := 0
	for {
		endpoint := c.endpoint(fmt.Sprintf("/v2/download/%s?offset=%d&wait=1", sid, offset))
		reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout())
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		c.addAuth(req)
		resp, err := c.httpClient.Do(req)
		if err != nil {
			cancel()
			if !isRetryableRequestError(err) {
				return fmt.Errorf("download request at offset=%d: %w", offset, err)
			}
			log.WithFields(log.Fields{
				"name":       c.clientName(),
				"session_id": sid,
				"offset":     offset,
				"attempt":    failureAttempt + 1,
			}).WithError(err).Warn("httptun client v2 download request interrupted, retrying")
			_ = c.resumeV2(ctx, sid, resume)
			if waitErr := c.waitDownloadRetry(ctx, &failureSince, &failureAttempt, 0); waitErr != nil {
				return fmt.Errorf("download request retry window exhausted at offset=%d: %w", offset, err)
			}
			continue
		}
		payload, readErr := readLimitedBody(resp.Body, int64(max(c.cfg.MaxFrameSize, 64*1024)))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode != http.StatusOK {
			if isRetryableStatus(resp.StatusCode) {
				log.WithFields(log.Fields{
					"name":        c.clientName(),
					"session_id":  sid,
					"offset":      offset,
					"status_code": resp.StatusCode,
					"attempt":     failureAttempt + 1,
				}).Warn("httptun client v2 download got retryable status")
				if err := c.waitDownloadRetry(ctx, &failureSince, &failureAttempt, parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())); err != nil {
					return fmt.Errorf("download retry window exhausted at offset=%d: %w", offset, &httpStatusError{Op: "v2 download", StatusCode: resp.StatusCode})
				}
				continue
			}
			return fmt.Errorf("download at offset=%d: %w", offset, &httpStatusError{Op: "v2 download", StatusCode: resp.StatusCode})
		}
		if len(payload) > 0 {
			n, err := local.Write(payload)
			if err != nil {
				return fmt.Errorf("write local at offset=%d payload=%d written=%d next=%q fin=%q body_err=%v: %w",
					offset, len(payload), n, resp.Header.Get(headerNextOffset), resp.Header.Get(headerFIN), readErr, err)
			}
			offset += int64(n)
			if n != len(payload) {
				return fmt.Errorf("write local at offset=%d payload=%d written=%d: %w", offset-int64(n), len(payload), n, io.ErrShortWrite)
			}
			if err := c.ackDownloadV2(ctx, sid, offset); err != nil {
				return fmt.Errorf("ack download offset=%d: %w", offset, err)
			}
			resume.mu.Lock()
			resume.downloadAcked = offset
			resume.mu.Unlock()
		}
		if readErr != nil {
			if isRetryableResponseReadError(readErr) {
				log.WithFields(log.Fields{
					"name":          c.clientName(),
					"session_id":    sid,
					"offset":        offset,
					"body_bytes":    len(payload),
					"next_offset":   resp.Header.Get(headerNextOffset),
					"fin":           resp.Header.Get(headerFIN),
					"retry_attempt": failureAttempt + 1,
				}).WithError(readErr).Warn("httptun client v2 download body interrupted, retrying from acknowledged offset")
				if err := c.waitDownloadRetry(ctx, &failureSince, &failureAttempt, 0); err != nil {
					return fmt.Errorf("download body retry window exhausted at offset=%d: %w", offset, readErr)
				}
				continue
			}
			return fmt.Errorf("download body at offset=%d bytes=%d next=%q fin=%q: %w",
				offset, len(payload), resp.Header.Get(headerNextOffset), resp.Header.Get(headerFIN), readErr)
		}
		next, err := strconv.ParseInt(resp.Header.Get(headerNextOffset), 10, 64)
		if err != nil || next != offset {
			return fmt.Errorf("invalid download next offset: local=%d header=%q body_bytes=%d fin=%q",
				offset, resp.Header.Get(headerNextOffset), len(payload), resp.Header.Get(headerFIN))
		}
		failureSince = time.Time{}
		failureAttempt = 0
		if resp.Header.Get(headerFIN) == "1" {
			if tcp, ok := local.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
			return nil
		}
	}
}

func (c *Client) waitDownloadRetry(ctx context.Context, failureSince *time.Time, attempt *int, retryAfter time.Duration) error {
	if failureSince.IsZero() {
		*failureSince = time.Now()
	}
	remaining := c.retryWindow() - time.Since(*failureSince)
	if remaining <= 0 {
		return context.DeadlineExceeded
	}
	*attempt = *attempt + 1
	waitCtx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	return c.waitRetry(waitCtx, *attempt, retryAfter)
}

func (c *Client) resumeV2(ctx context.Context, sid string, state *clientResumeState) error {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.requestID == "" {
		state.requestID = newPacketRequestID()
	}
	body, _ := json.Marshal(struct {
		ResumeToken         string `json:"resume_token"`
		RequestID           string `json:"req_id"`
		UploadAckedOffset   int64  `json:"upload_acked_offset"`
		DownloadAckedOffset int64  `json:"download_acked_offset"`
	}{state.token, state.requestID, state.uploadAcked, state.downloadAcked})
	reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout())
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.endpoint("/v2/resume/"+sid), bytes.NewReader(body))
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
		return &httpStatusError{Op: "v2 resume", StatusCode: resp.StatusCode}
	}
	var out struct {
		ResumeToken       string `json:"resume_token"`
		UploadAckedOffset int64  `json:"upload_acked_offset"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	if out.ResumeToken == "" || out.UploadAckedOffset < state.uploadAcked {
		return fmt.Errorf("invalid resume response")
	}
	state.token = out.ResumeToken
	state.uploadAcked = out.UploadAckedOffset
	state.requestID = ""
	return nil
}

func (c *Client) ackDownloadV2(ctx context.Context, sid string, offset int64) error {
	body, _ := json.Marshal(struct {
		DownloadOffset int64 `json:"download_offset"`
	}{offset})
	retryCtx, cancel := context.WithTimeout(ctx, c.retryWindow())
	defer cancel()
	for attempt := 1; ; attempt++ {
		reqCtx, reqCancel := context.WithTimeout(retryCtx, c.requestTimeout())
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, c.endpoint("/v2/ack/"+sid), bytes.NewReader(body))
		c.addAuth(req)
		resp, err := c.httpClient.Do(req)
		if err != nil {
			reqCancel()
			if !isRetryableRequestError(err) || retryCtx.Err() != nil {
				return err
			}
			if err := c.waitRetry(retryCtx, attempt, 0); err != nil {
				return err
			}
			continue
		}
		_, readErr := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		reqCancel()
		if resp.StatusCode == http.StatusOK && readErr == nil {
			return nil
		}
		if !isRetryableStatus(resp.StatusCode) || retryCtx.Err() != nil {
			return &httpStatusError{Op: "v2 ack", StatusCode: resp.StatusCode}
		}
		if err := c.waitRetry(retryCtx, attempt, parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())); err != nil {
			return err
		}
	}
}
