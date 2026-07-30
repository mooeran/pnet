package httptun

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type countedReadConn struct {
	net.Conn
	reads atomic.Int32
}

func (c *countedReadConn) Read([]byte) (int, error) { c.reads.Add(1); return 0, io.EOF }

type dataEOFConn struct {
	net.Conn
	data []byte
	sent bool
}

func (c *dataEOFConn) Read(p []byte) (int, error) {
	if c.sent {
		return 0, io.EOF
	}
	c.sent = true
	return copy(p, c.data), io.EOF
}

func TestNewServerCloudflareFriendlyDefaults(t *testing.T) {
	server, err := NewServer(ServerConfig{
		TunnelPath:   "/tunnel",
		AllowTargets: []string{"127.0.0.1:22"},
	})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}
	defer server.Close()

	if server.cfg.SessionIdleTimeout != 180*time.Second {
		t.Fatalf("SessionIdleTimeout = %v, want 180s", server.cfg.SessionIdleTimeout)
	}
	if server.cfg.DialTimeout != 8*time.Second {
		t.Fatalf("DialTimeout = %v, want 8s", server.cfg.DialTimeout)
	}
	if server.cfg.PacketDownloadTimeout != 10*time.Second {
		t.Fatalf("PacketDownloadTimeout = %v, want 10s", server.cfg.PacketDownloadTimeout)
	}
	if server.cfg.MaxFrameSize != 64*1024 {
		t.Fatalf("MaxFrameSize = %d, want 65536", server.cfg.MaxFrameSize)
	}
	wantResumeBuffer := defaultResumeBufferSize(server.cfg.MaxSessions, server.cfg.MaxFrameSize)
	if server.cfg.ResumeBufferSize != wantResumeBuffer {
		t.Fatalf("ResumeBufferSize = %d, want %d", server.cfg.ResumeBufferSize, wantResumeBuffer)
	}
	if server.cfg.Mode != "auto" {
		t.Fatalf("Mode = %q, want auto", server.cfg.Mode)
	}
}

func TestDefaultResumeBufferSizeHonorsAggregateBudget(t *testing.T) {
	if got, want := defaultResumeBufferSize(512, 64*1024), 128*1024; got != want {
		t.Fatalf("defaultResumeBufferSize(512) = %d, want %d", got, want)
	}
	if got, want := defaultResumeBufferSize(2048, 64*1024), 64*1024; got != want {
		t.Fatalf("defaultResumeBufferSize(2048) = %d, want frame-size floor %d", got, want)
	}
}

func TestDownloadV2FullResumeBufferDoesNotReadBackend(t *testing.T) {
	h, err := NewServer(ServerConfig{TunnelPath: "/t", AllowTargets: []string{"target"}, ResumeBufferSize: 4, PacketDownloadTimeout: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	s, _ := h.sessions.Create("target")
	s.ConfigureV2(4)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	conn := &countedReadConn{Conn: left}
	s.BindConn(conn)
	if !s.AppendDownload([]byte("1234")) {
		t.Fatal("seed buffer")
	}
	req := httptest.NewRequest(http.MethodGet, "/t/v2/download/"+s.ID+"?offset=4&wait=1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || conn.reads.Load() != 0 {
		t.Fatalf("status=%d backend reads=%d", rec.Code, conn.reads.Load())
	}
}

func TestDownloadV2BackendEOFClosesDownloadDirection(t *testing.T) {
	h, err := NewServer(ServerConfig{TunnelPath: "/t", AllowTargets: []string{"target"}, ResumeBufferSize: 4, PacketDownloadTimeout: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	s, _ := h.sessions.Create("target")
	s.ConfigureV2(4)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	s.BindConn(&countedReadConn{Conn: left})
	req := httptest.NewRequest(http.MethodGet, "/t/v2/download/"+s.ID+"?offset=0&wait=1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || s.State() != SessionHalfClosedDownload {
		t.Fatalf("status=%d state=%s", rec.Code, s.State())
	}
}

func TestDownloadV2BackendEOFRetainsTerminalTombstone(t *testing.T) {
	h, err := NewServer(ServerConfig{TunnelPath: "/t", AllowTargets: []string{"target"}, ResumeBufferSize: 4, PacketDownloadTimeout: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	s, _ := h.sessions.Create("target")
	s.ConfigureV2(4)
	_, _ = s.InitializeResume("", time.Minute)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	s.BindConn(&countedReadConn{Conn: left})
	s.CloseUpload(time.Now())
	req := httptest.NewRequest(http.MethodGet, "/t/v2/download/"+s.ID+"?offset=0&wait=1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || h.sessions.Count() != 1 {
		t.Fatalf("status=%d sessions=%d", rec.Code, h.sessions.Count())
	}
	retry := httptest.NewRequest(http.MethodGet, "/t/v2/download/"+s.ID+"?offset=0&wait=1", nil)
	retryRec := httptest.NewRecorder()
	h.ServeHTTP(retryRec, retry)
	if retryRec.Code != http.StatusOK || retryRec.Header().Get(headerFIN) != "1" {
		t.Fatalf("retry status=%d fin=%q", retryRec.Code, retryRec.Header().Get(headerFIN))
	}
	s.mu.Lock()
	s.downloadTombstoneUntil = time.Now().Add(-time.Second)
	s.mu.Unlock()
	expired := httptest.NewRequest(http.MethodGet, "/t/v2/download/"+s.ID+"?offset=0&wait=1", nil)
	expiredRec := httptest.NewRecorder()
	h.ServeHTTP(expiredRec, expired)
	if expiredRec.Code != http.StatusNotFound || h.sessions.Count() != 0 {
		t.Fatalf("expired status=%d sessions=%d", expiredRec.Code, h.sessions.Count())
	}
}

func TestDownloadV2TailDataAndEOFAreReplayable(t *testing.T) {
	h, err := NewServer(ServerConfig{TunnelPath: "/t", AllowTargets: []string{"target"}, ResumeBufferSize: 16, ResumeGracePeriod: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	s, _ := h.sessions.Create("target")
	s.ConfigureV2(16)
	_, _ = s.InitializeResume("", time.Minute)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	s.BindConn(&dataEOFConn{Conn: left, data: []byte("tail")})
	s.CloseUpload(time.Now())
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/t/v2/download/"+s.ID+"?offset=0&wait=1", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "tail" || rec.Header().Get(headerFIN) != "1" {
			t.Fatalf("try=%d status=%d body=%q fin=%q", i, rec.Code, rec.Body.String(), rec.Header().Get(headerFIN))
		}
	}
}

func TestOpenV2CapacityPreservesTerminalTombstoneReplay(t *testing.T) {
	targetAddr, _ := startCountingTarget(t)
	h, err := NewServer(ServerConfig{
		TunnelPath:        "/t",
		AllowTargets:      []string{targetAddr},
		MaxSessions:       1,
		ResumeBufferSize:  16,
		ResumeGracePeriod: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ts := httptest.NewServer(h)
	defer ts.Close()

	open := func() (*http.Response, OpenResponse) {
		t.Helper()
		body := bytes.NewBufferString(fmt.Sprintf(`{"version":2,"target":%q,"mode":"packet"}`, targetAddr))
		resp, err := http.Post(ts.URL+"/t/v2/open", "application/json", body)
		if err != nil {
			t.Fatalf("open request: %v", err)
		}
		var opened OpenResponse
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&opened); err != nil {
				resp.Body.Close()
				t.Fatalf("decode open response: %v", err)
			}
		}
		return resp, opened
	}

	openResp, opened := open()
	openResp.Body.Close()
	if openResp.StatusCode != http.StatusOK {
		t.Fatalf("first open status=%d", openResp.StatusCode)
	}
	finReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/t/v2/upload/"+opened.SessionID+"?offset=0", nil)
	finReq.Header.Set(headerFIN, "1")
	finResp, err := http.DefaultClient.Do(finReq)
	if err != nil {
		t.Fatalf("upload FIN: %v", err)
	}
	finResp.Body.Close()
	if finResp.StatusCode != http.StatusOK {
		t.Fatalf("upload FIN status=%d", finResp.StatusCode)
	}
	session, ok := h.sessions.Get(opened.SessionID)
	if !ok {
		t.Fatal("opened session not found")
	}
	session.BindConn(&dataEOFConn{Conn: session.Conn(), data: []byte("tail")})

	downloadURL := ts.URL + "/t/v2/download/" + opened.SessionID + "?offset=0&wait=1"
	terminalResp, err := http.Get(downloadURL)
	if err != nil {
		t.Fatalf("terminal download: %v", err)
	}
	terminalBody, err := io.ReadAll(terminalResp.Body)
	terminalResp.Body.Close()
	if err != nil {
		t.Fatalf("read terminal download: %v", err)
	}
	if terminalResp.StatusCode != http.StatusOK || string(terminalBody) != "tail" || terminalResp.Header.Get(headerFIN) != "1" {
		t.Fatalf("terminal status=%d body=%q fin=%q", terminalResp.StatusCode, terminalBody, terminalResp.Header.Get(headerFIN))
	}

	blockedResp, _ := open()
	blockedResp.Body.Close()
	if blockedResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("open under tombstone pressure status=%d, want 429", blockedResp.StatusCode)
	}

	replayResp, err := http.Get(downloadURL)
	if err != nil {
		t.Fatalf("terminal replay: %v", err)
	}
	replayed, err := io.ReadAll(replayResp.Body)
	replayResp.Body.Close()
	if err != nil {
		t.Fatalf("read terminal replay: %v", err)
	}
	if replayResp.StatusCode != http.StatusOK || string(replayed) != "tail" || replayResp.Header.Get(headerFIN) != "1" {
		t.Fatalf("replay status=%d body=%q fin=%q", replayResp.StatusCode, replayed, replayResp.Header.Get(headerFIN))
	}
}

func TestUploadV2FINRetryIsIdempotent(t *testing.T) {
	h, err := NewServer(ServerConfig{TunnelPath: "/t", AllowTargets: []string{"target"}, ResumeBufferSize: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	s, _ := h.sessions.Create("target")
	s.ConfigureV2(16)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	s.BindConn(left)
	got := make(chan string, 1)
	go func() { b := make([]byte, 3); _, _ = io.ReadFull(right, b); got <- string(b) }()
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/t/v2/upload/"+s.ID+"?offset=0", bytes.NewReader([]byte("abc")))
		req.Header.Set(headerFIN, "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get(headerAck) != "3" {
			t.Fatalf("try=%d status=%d ack=%q", i, rec.Code, rec.Header().Get(headerAck))
		}
	}
	if data := <-got; data != "abc" {
		t.Fatalf("target=%q", data)
	}
}

func TestExpiredResumeRemovesSession(t *testing.T) {
	h, err := NewServer(ServerConfig{TunnelPath: "/t", AllowTargets: []string{"target"}, ResumeGracePeriod: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	s, _ := h.sessions.Create("target")
	s.ConfigureV2(4)
	token, _ := s.InitializeResume("", time.Second)
	s.Detach(time.Now().Add(-2 * time.Second))
	body, _ := json.Marshal(map[string]any{"resume_token": token, "req_id": "req", "upload_acked_offset": 0, "download_acked_offset": 0})
	req := httptest.NewRequest(http.MethodPost, "/t/v2/resume/"+s.ID, bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || h.sessions.Count() != 0 {
		t.Fatalf("status=%d sessions=%d", rec.Code, h.sessions.Count())
	}
}

func TestServerOpenUnauthorized(t *testing.T) {
	h, err := NewServer(ServerConfig{
		TunnelPath:   "/_tunnel/test",
		AuthToken:    "token",
		AllowTargets: []string{"127.0.0.1:5432"},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer h.Close()

	req := httptest.NewRequest(http.MethodPost, "/_tunnel/test/v1/open", bytes.NewReader([]byte(`{"target":"127.0.0.1:5432"}`)))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
}

func TestServerOpenForbiddenTarget(t *testing.T) {
	h, err := NewServer(ServerConfig{
		TunnelPath:   "/_tunnel/test",
		AuthToken:    "token",
		AllowTargets: []string{"127.0.0.1:5432"},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer h.Close()

	req := httptest.NewRequest(http.MethodPost, "/_tunnel/test/v1/open", bytes.NewReader([]byte(`{"target":"127.0.0.1:1"}`)))
	req.Header.Set("Authorization", "Bearer token")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr.Code)
	}
}

func TestServerUploadDownloadFlow(t *testing.T) {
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

	openBody := []byte(`{"version":1,"target":"` + targetAddr + `","mode":"stream"}`)
	openReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/_tunnel/test/v1/open", bytes.NewReader(openBody))
	openReq.Header.Set("Authorization", "Bearer token")
	openResp, err := http.DefaultClient.Do(openReq)
	if err != nil {
		t.Fatalf("open request: %v", err)
	}
	defer openResp.Body.Close()
	if openResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(openResp.Body)
		t.Fatalf("unexpected open status=%d body=%s", openResp.StatusCode, string(body))
	}

	var opened OpenResponse
	if err := json.NewDecoder(openResp.Body).Decode(&opened); err != nil {
		t.Fatalf("decode open response: %v", err)
	}
	if opened.SessionID == "" {
		t.Fatal("expected session_id")
	}

	downloadDone := make(chan error, 1)
	go func() {
		dlReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/_tunnel/test/v1/download/"+opened.SessionID, nil)
		dlReq.Header.Set("Authorization", "Bearer token")
		dlResp, err := http.DefaultClient.Do(dlReq)
		if err != nil {
			downloadDone <- err
			return
		}
		defer dlResp.Body.Close()
		if dlResp.StatusCode != http.StatusOK {
			downloadDone <- err
			return
		}

		frame, err := ReadFrame(dlResp.Body, 64*1024)
		if err != nil {
			downloadDone <- err
			return
		}
		if frame.Type != FrameData || string(frame.Payload) != "hello-httptun" {
			downloadDone <- err
			return
		}

		fin, err := ReadFrame(dlResp.Body, 64*1024)
		if err != nil {
			downloadDone <- err
			return
		}
		if fin.Type != FrameFIN {
			downloadDone <- err
			return
		}
		downloadDone <- nil
	}()

	var uploadBuf bytes.Buffer
	if err := WriteFrame(&uploadBuf, FrameData, []byte("hello-httptun"), 64*1024); err != nil {
		t.Fatalf("write data frame: %v", err)
	}
	if err := WriteFrame(&uploadBuf, FrameFIN, nil, 64*1024); err != nil {
		t.Fatalf("write fin frame: %v", err)
	}

	upReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/_tunnel/test/v1/upload/"+opened.SessionID, &uploadBuf)
	upReq.Header.Set("Authorization", "Bearer token")
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatalf("upload request: %v", err)
	}
	defer upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(upResp.Body)
		t.Fatalf("unexpected upload status=%d body=%s", upResp.StatusCode, string(body))
	}

	select {
	case err := <-downloadDone:
		if err != nil {
			t.Fatalf("download failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("download timed out")
	}
}

func TestPickMode(t *testing.T) {
	if got := pickMode("packet", "auto"); got != "packet" {
		t.Fatalf("expected packet, got %s", got)
	}
	if got := pickMode("auto", "auto"); got != "stream" {
		t.Fatalf("expected stream fallback, got %s", got)
	}
	if got := pickMode("packet", "stream"); got != "stream" {
		t.Fatalf("expected server override stream, got %s", got)
	}
}

func TestAbortStreamUploadDeletesOnlyNonPacketSession(t *testing.T) {
	manager := NewSessionManager(10, time.Minute)
	defer manager.Close()
	server := &Server{sessions: manager}

	streamSession, err := manager.Create("target")
	if err != nil {
		t.Fatal(err)
	}
	server.abortStreamUpload(streamSession, "", "upload_read_error")
	if _, ok := manager.Get(streamSession.ID); ok {
		t.Fatal("stream session was not deleted")
	}

	packetSession, err := manager.Create("target")
	if err != nil {
		t.Fatal(err)
	}
	server.abortStreamUpload(packetSession, "upload:req", "upload_read_error")
	if _, ok := manager.Get(packetSession.ID); !ok {
		t.Fatal("packet session should remain resumable")
	}
}

func TestServerReplayDuplicatePacketUploadRequestID(t *testing.T) {
	targetAddr, writtenBytes := startCountingTarget(t)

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

	openBody := []byte(`{"version":1,"target":"` + targetAddr + `","mode":"packet"}`)
	openReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/_tunnel/test/v1/open", bytes.NewReader(openBody))
	openReq.Header.Set("Authorization", "Bearer token")
	openResp, err := http.DefaultClient.Do(openReq)
	if err != nil {
		t.Fatalf("open request: %v", err)
	}
	defer openResp.Body.Close()
	if openResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(openResp.Body)
		t.Fatalf("unexpected open status=%d body=%s", openResp.StatusCode, string(body))
	}

	var opened OpenResponse
	if err := json.NewDecoder(openResp.Body).Decode(&opened); err != nil {
		t.Fatalf("decode open response: %v", err)
	}

	var uploadBuf bytes.Buffer
	if err := WriteFrame(&uploadBuf, FrameData, []byte("dup-id-test"), 64*1024); err != nil {
		t.Fatalf("write data frame: %v", err)
	}

	reqID := "dup-req-1"
	uploadURL := ts.URL + "/_tunnel/test/v1/upload/" + opened.SessionID + "?seq=1&req_id=" + reqID

	firstReq, _ := http.NewRequest(http.MethodPost, uploadURL, bytes.NewReader(uploadBuf.Bytes()))
	firstReq.Header.Set("Authorization", "Bearer token")
	firstReq.Header.Set("Content-Type", "application/octet-stream")
	firstResp, err := http.DefaultClient.Do(firstReq)
	if err != nil {
		t.Fatalf("first upload request: %v", err)
	}
	defer firstResp.Body.Close()
	if firstResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(firstResp.Body)
		t.Fatalf("unexpected first upload status=%d body=%s", firstResp.StatusCode, string(body))
	}

	secondReq, _ := http.NewRequest(http.MethodPost, uploadURL, bytes.NewReader(uploadBuf.Bytes()))
	secondReq.Header.Set("Authorization", "Bearer token")
	secondReq.Header.Set("Content-Type", "application/octet-stream")
	secondResp, err := http.DefaultClient.Do(secondReq)
	if err != nil {
		t.Fatalf("second upload request: %v", err)
	}
	defer secondResp.Body.Close()
	if secondResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(secondResp.Body)
		t.Fatalf("expected 200 for duplicate req_id replay, got status=%d body=%s", secondResp.StatusCode, string(body))
	}

	time.Sleep(20 * time.Millisecond)
	if got, want := writtenBytes.Load(), int64(len("dup-id-test")); got != want {
		t.Fatalf("expected backend writes=%d (deduped), got %d", want, got)
	}
}

func TestServerReplayDuplicatePacketDownloadRequestID(t *testing.T) {
	targetAddr := startEchoTarget(t)

	h, err := NewServer(ServerConfig{
		TunnelPath:            "/_tunnel/test",
		AuthToken:             "token",
		AllowTargets:          []string{targetAddr},
		MaxFrameSize:          64 * 1024,
		SessionIdleTimeout:    2 * time.Second,
		PacketDownloadTimeout: 80 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer h.Close()

	ts := httptest.NewServer(h)
	defer ts.Close()

	openBody := []byte(`{"version":1,"target":"` + targetAddr + `","mode":"packet"}`)
	openReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/_tunnel/test/v1/open", bytes.NewReader(openBody))
	openReq.Header.Set("Authorization", "Bearer token")
	openResp, err := http.DefaultClient.Do(openReq)
	if err != nil {
		t.Fatalf("open request: %v", err)
	}
	defer openResp.Body.Close()
	if openResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(openResp.Body)
		t.Fatalf("unexpected open status=%d body=%s", openResp.StatusCode, string(body))
	}

	var opened OpenResponse
	if err := json.NewDecoder(openResp.Body).Decode(&opened); err != nil {
		t.Fatalf("decode open response: %v", err)
	}

	var uploadBuf bytes.Buffer
	if err := WriteFrame(&uploadBuf, FrameData, []byte("dup-dl-payload"), 64*1024); err != nil {
		t.Fatalf("write data frame: %v", err)
	}
	uploadReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/_tunnel/test/v1/upload/"+opened.SessionID+"?seq=1&req_id=dl-seed", bytes.NewReader(uploadBuf.Bytes()))
	uploadReq.Header.Set("Authorization", "Bearer token")
	uploadReq.Header.Set("Content-Type", "application/octet-stream")
	uploadResp, err := http.DefaultClient.Do(uploadReq)
	if err != nil {
		t.Fatalf("seed upload request: %v", err)
	}
	defer uploadResp.Body.Close()
	if uploadResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(uploadResp.Body)
		t.Fatalf("unexpected seed upload status=%d body=%s", uploadResp.StatusCode, string(body))
	}

	reqID := "dup-dl-req-1"
	downloadURL := ts.URL + "/_tunnel/test/v1/download/" + opened.SessionID + "?packet=1&req_id=" + reqID

	firstReq, _ := http.NewRequest(http.MethodGet, downloadURL, nil)
	firstReq.Header.Set("Authorization", "Bearer token")
	firstResp, err := http.DefaultClient.Do(firstReq)
	if err != nil {
		t.Fatalf("first download request: %v", err)
	}
	defer firstResp.Body.Close()
	if firstResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(firstResp.Body)
		t.Fatalf("unexpected first download status=%d body=%s", firstResp.StatusCode, string(body))
	}
	firstPayload, err := readPacketResponseAndGetFirstData(firstResp.Body, 64*1024)
	if err != nil {
		t.Fatalf("read first replay payload: %v", err)
	}

	secondReq, _ := http.NewRequest(http.MethodGet, downloadURL, nil)
	secondReq.Header.Set("Authorization", "Bearer token")
	secondResp, err := http.DefaultClient.Do(secondReq)
	if err != nil {
		t.Fatalf("second download request: %v", err)
	}
	if secondResp.StatusCode == http.StatusConflict {
		_ = secondResp.Body.Close()
		time.Sleep(30 * time.Millisecond)
		secondReq, _ = http.NewRequest(http.MethodGet, downloadURL, nil)
		secondReq.Header.Set("Authorization", "Bearer token")
		secondResp, err = http.DefaultClient.Do(secondReq)
		if err != nil {
			t.Fatalf("second download retry request: %v", err)
		}
	}
	defer secondResp.Body.Close()
	if secondResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(secondResp.Body)
		t.Fatalf("expected 200 for duplicate download req_id replay, got status=%d body=%s", secondResp.StatusCode, string(body))
	}
	secondPayload, err := readPacketResponseAndGetFirstData(secondResp.Body, 64*1024)
	if err != nil {
		t.Fatalf("read second replay payload: %v", err)
	}
	if !bytes.Equal(firstPayload, secondPayload) {
		t.Fatalf("expected duplicate replay payload to match first response, first=%q second=%q", string(firstPayload), string(secondPayload))
	}
}

func TestServerReplaysPacketDownloadAfterResponseWriteFailure(t *testing.T) {
	h, err := NewServer(ServerConfig{
		TunnelPath:            "/_tunnel/test",
		AllowTargets:          []string{"127.0.0.1:1"},
		MaxFrameSize:          64 * 1024,
		SessionIdleTimeout:    time.Second,
		PacketDownloadTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer h.Close()

	session, err := h.sessions.Create("127.0.0.1:1")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	serverConn, targetConn := net.Pipe()
	defer targetConn.Close()
	session.BindConn(serverConn)

	const payload = "replay-after-write-failure"
	writeDone := make(chan error, 1)
	go func() {
		_, err := targetConn.Write([]byte(payload))
		writeDone <- err
	}()

	req := httptest.NewRequest(http.MethodGet, "/v1/download/"+session.ID+"?packet=1&req_id=retry-me", nil)
	h.handleDownload(&failingResponseWriter{header: make(http.Header)}, req, session.ID)
	if err := <-writeDone; err != nil {
		t.Fatalf("write target payload: %v", err)
	}

	replay := httptest.NewRecorder()
	h.handleDownload(replay, req, session.ID)
	if replay.Code != http.StatusOK {
		t.Fatalf("unexpected replay status: %d", replay.Code)
	}
	frame, err := ReadFrame(replay.Body, 64*1024)
	if err != nil {
		t.Fatalf("read replay frame: %v", err)
	}
	if got := string(frame.Payload); frame.Type != FrameData || got != payload {
		t.Fatalf("unexpected replay frame: type=%d payload=%q", frame.Type, got)
	}
}

type failingResponseWriter struct {
	header http.Header
}

func (w *failingResponseWriter) Header() http.Header         { return w.header }
func (w *failingResponseWriter) WriteHeader(_ int)           {}
func (w *failingResponseWriter) Write(_ []byte) (int, error) { return 0, io.ErrClosedPipe }

func TestOpenRequestCacheKeepsInFlightOnOverflow(t *testing.T) {
	s := &Server{openReq: make(map[string]*openRequestEntry)}

	_, inFlight, _ := s.startOpenRequest("keep-inflight")
	if inFlight {
		t.Fatal("first startOpenRequest should not be in-flight conflict")
	}

	for i := 0; i < maxTrackedOpenRequestIDs+32; i++ {
		k := fmt.Sprintf("k-%d", i)
		s.startOpenRequest(k)
		s.completeOpenRequest(k, OpenResponse{SessionID: k})
	}

	if _, ok := s.openReq["keep-inflight"]; !ok {
		t.Fatal("in-flight open request was evicted under overflow")
	}

	cached, stillInFlight, _ := s.startOpenRequest("keep-inflight")
	if cached || !stillInFlight {
		t.Fatalf("expected keep-inflight to remain in-flight, got cached=%v inFlight=%v", cached, stillInFlight)
	}

	s.completeOpenRequest("keep-inflight", OpenResponse{SessionID: "keep-sid"})
	cached, stillInFlight, resp := s.startOpenRequest("keep-inflight")
	if !cached || stillInFlight || resp.SessionID != "keep-sid" {
		t.Fatalf("expected cached completed response, got cached=%v inFlight=%v resp=%+v", cached, stillInFlight, resp)
	}
}

func TestOpenRequestCompleteMaintainsCacheLimit(t *testing.T) {
	s := &Server{openReq: make(map[string]*openRequestEntry)}

	for i := 0; i < maxTrackedOpenRequestIDs; i++ {
		k := fmt.Sprintf("done-%d", i)
		s.startOpenRequest(k)
		s.completeOpenRequest(k, OpenResponse{SessionID: k})
	}

	s.completeOpenRequest("late-writeback", OpenResponse{SessionID: "late"})
	if got := len(s.openReqOrder); got > maxTrackedOpenRequestIDs {
		t.Fatalf("open request order exceeds limit after complete writeback: got=%d limit=%d", got, maxTrackedOpenRequestIDs)
	}
	if got := len(s.openReq); got > maxTrackedOpenRequestIDs {
		t.Fatalf("open request map exceeds limit after complete writeback: got=%d limit=%d", got, maxTrackedOpenRequestIDs)
	}
}

func readPacketResponseAndGetFirstData(r io.Reader, maxFrameSize int) ([]byte, error) {
	var first []byte
	for {
		frame, err := ReadFrame(r, maxFrameSize)
		if err != nil {
			if err == io.EOF {
				return first, nil
			}
			return nil, err
		}
		switch frame.Type {
		case FrameData:
			if first == nil {
				first = append([]byte(nil), frame.Payload...)
			}
		case FrameFIN, FramePing:
			continue
		default:
			return first, nil
		}
	}
}

func startEchoTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo target: %v", err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func startCountingTarget(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen counting target: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	written := &atomic.Int64{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						written.Add(int64(n))
					}
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), written
}
