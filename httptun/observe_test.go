package httptun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"golang.org/x/net/http2"
)

func captureHTTPTunLogs(t *testing.T) *logtest.Hook {
	t.Helper()
	logger := log.StandardLogger()
	hooks, level := logger.ReplaceHooks(make(log.LevelHooks)), logger.GetLevel()
	hook := logtest.NewGlobal()
	logger.SetLevel(log.DebugLevel)
	t.Cleanup(func() {
		logger.SetLevel(level)
		logger.ReplaceHooks(hooks)
	})
	return hook
}

func sessionLog(t *testing.T, hook *logtest.Hook, side string, match func(map[string]any) bool) *log.Entry {
	t.Helper()
	var entry *log.Entry
	waitForSessionCondition(t, "session end log for "+side, func() bool {
		for _, e := range hook.AllEntries() {
			if e.Message == "httptun session ended" && e.Data["side"] == side && (match == nil || match(e.Data)) {
				entry = e
				return true
			}
		}
		return false
	})
	return entry
}

func sidDigest(id string) string {
	hash := sha256.Sum256([]byte(id))
	return hex.EncodeToString(hash[:12])
}

func requireLogRedaction(t *testing.T, hook *logtest.Hook, private ...string) {
	t.Helper()
	formatter := &log.JSONFormatter{}
	for _, entry := range hook.AllEntries() {
		if entry.Message == "" {
			continue
		}
		p, err := formatter.Format(entry)
		if err != nil {
			t.Fatal(err)
		}
		for i, secret := range private {
			if secret != "" && bytes.Contains(p, []byte(secret)) {
				t.Fatalf("log %q exposed private test value %d", entry.Message, i)
			}
		}
		if _, ok := entry.Data["error"]; ok {
			t.Fatalf("log %q contains a raw error", entry.Message)
		}
	}
}

func TestSessionLogsAcrossRotationsAndHalfClose(t *testing.T) {
	hook := captureHTTPTunLogs(t)
	downPaths := make(chan string, 32)
	h, ln := tcpSession(t, ServerConfig{RotateInterval: 200 * time.Millisecond, rotateGrace: time.Second},
		func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/tun/down/") {
					select {
					case downPaths <- r.URL.Path:
					default:
					}
				}
				next.ServeHTTP(w, r)
			})
		})
	c, err := NewClient(ClientConfig{
		Listen: "127.0.0.1:0", ServerURL: h.URL, TunnelPath: "/tun", Target: ln.Addr().String(),
		RequestTimeout: time.Second, EdgeFeedback: "observe",
	})
	if err != nil {
		t.Fatal(err)
	}
	local, target := localTunnel(t, c), acceptTarget(t, ln)
	path := awaitValue(t, downPaths)
	id, token, _ := strings.Cut(strings.TrimPrefix(path, "/tun/down/"), "/")
	hash := sidDigest(id)
	up, down := []byte("upload-private-content"), []byte("download-private-content")
	transfer(t, local, target, up)
	if err := local.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	requireClosed(t, target)
	_ = awaitValue(t, downPaths) // Keep the download working after upload FIN and a rebind.
	transfer(t, target, local, down)
	if err := target.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	requireClosed(t, local)
	for _, role := range []string{"client", "server"} {
		e := sessionLog(t, hook, role, nil)
		fields := e.Data
		if e.Level != log.DebugLevel || fields["sid_hash"] != hash || fields["end_type"] != endNormal ||
			fields["protocol"] != "h1" || fields["up_bytes"] != uint64(len(up)) || fields["down_bytes"] != uint64(len(down)) ||
			fields["uploads"].(uint64) < 2 || fields["uploads"] != fields["acks"] ||
			fields["rotations"].(uint64) == 0 || fields["rotation_rebound"].(uint64) == 0 ||
			fields["open_status"] != http.StatusOK || fields["up_status"] != http.StatusOK || fields["down_status"] != http.StatusOK {
			t.Fatalf("%s fields = %v", role, fields)
		}
		for _, field := range []string{"last_data_age_ms", "last_frame_age_ms", "last_ack_age_ms", "rotation_headers_ms", "rotation_first_ping_ms"} {
			if _, ok := fields[field]; !ok {
				t.Fatalf("%s summary missing %s: %v", role, field, fields)
			}
		}
		if role == "client" && (fields["edge_ip"] != "127.0.0.1" || fields["edge_source"] != "literal") ||
			role == "server" && (fields["edge_ip"] != "unknown" || fields["edge_source"] != "unknown") {
			t.Fatalf("%s attribution = %v", role, fields)
		}
	}
	c.Close()
	f := c.httpClient.Transport.(*adaptiveHTTPTransport).feedback
	history := f.history[feedbackKey{feedbackPrimary, protocolHTTP1}]
	if history == nil {
		t.Fatal("completed download did not reach feedback")
	}
	if totals := history.totals(time.Now(), time.Time{}); totals.sessions != 1 || totals.established != 1 ||
		totals.rotations == 0 || totals.rebound == 0 || totals.qualified != 0 {
		t.Fatalf("unexpected observed cohort: %+v", totals)
	}
	requireLogRedaction(t, hook, id, token, path, h.URL, string(up), string(down))
}

type readFaultConn struct {
	net.Conn
	ready <-chan struct{}
	err   error
}

func (c readFaultConn) Read([]byte) (int, error) {
	<-c.ready
	return 0, c.err
}

func TestClientFirstCauseSurvivesCancelAndRedactsErrors(t *testing.T) {
	hook := captureHTTPTunLogs(t)
	const serverURL = "https://sensitive.test"
	const auth = "private-auth-credential"
	const payload = "private-unlogged-body"
	id := tokenEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	token := tokenEncoding.EncodeToString(bytes.Repeat([]byte{2}, downTokenSize))
	secret := tokenEncoding.EncodeToString(bytes.Repeat([]byte{3}, secretSize))
	resp, err := json.Marshal(OpenResponse{
		SessionID: id, SessionSecret: secret, DownToken: token,
		MaxFrameSize: 64, MaxUploadSize: minUploadSize, CoalesceMS: 2, PingIntervalMS: 500, RotateGraceMS: 500,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawErr := fmt.Errorf("private error %s %s %s %s %s %s", serverURL, auth, id, token, secret, payload)
	c, err := NewClient(ClientConfig{
		Listen: "127.0.0.1:0", ServerURL: serverURL, TunnelPath: "/tun", Target: "target",
		AuthToken: auth, ConnectionSharing: "shared",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	downStarted := make(chan struct{})
	status := func(body []byte) *http.Response {
		return &http.Response{StatusCode: http.StatusOK, ProtoMajor: 1, Body: io.NopCloser(bytes.NewReader(body))}
	}
	c.httpClient = tunnelHTTPClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(req.URL.Path, "/open"):
			return status(resp), nil
		case req.Method == http.MethodGet:
			close(downStarted)
			<-req.Context().Done()
			return nil, &url.Error{Op: "Get", URL: req.URL.String(), Err: req.Context().Err()}
		case strings.HasPrefix(req.URL.Path, "/tun/close/"):
			return status(nil), nil
		default:
			t.Error("unexpected request type")
			return nil, rawErr
		}
	}))
	local, app := net.Pipe()
	defer app.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_ = c.tunnelConn(ctx, readFaultConn{Conn: local, ready: downStarted, err: rawErr})
	e := sessionLog(t, hook, "client", nil)
	if e.Level != log.InfoLevel || e.Data["sid_hash"] != sidDigest(id) || e.Data["first_stage"] != "up_local_read" ||
		e.Data["end_type"] != endLocal || e.Data["close_status"] != http.StatusOK || e.Data["edge_ip"] != "unknown" {
		t.Fatalf("wrong first cause or status: %v", e.Data)
	}
	requireLogRedaction(t, hook, serverURL, auth, id, token, secret, payload)
}

func TestServerSessionEndCauses(t *testing.T) {
	for _, tc := range []struct {
		name, stage string
		kind        endKind
	}{
		{"target dial", "open_target_dial", endTarget},
		{"target read", "down_target_read", endTarget},
		{"stopped", "session", endStopped},
		{"active close", "close_request", endActiveClose},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook := captureHTTPTunLogs(t)
			const private = "sensitive-target-failure"
			conn, target := net.Pipe()
			defer target.Close()
			defer conn.Close()
			ready := make(chan struct{})
			release := sync.OnceFunc(func() { close(ready) })
			defer release()
			s, err := NewServer(ServerConfig{
				TunnelPath: "/tun", AuthToken: "auth-private", AllowTargets: []string{"target"},
				Dialer: dialFunc(func(context.Context, string, string) (net.Conn, error) {
					if tc.name == "target dial" {
						return nil, errors.New(private)
					}
					if tc.name == "target read" {
						return readFaultConn{Conn: conn, ready: ready, err: errors.New(private)}, nil
					}
					return conn, nil
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			h := httptest.NewServer(s)
			t.Cleanup(h.Close)
			t.Cleanup(s.Close)
			var hash, token, secret string
			switch tc.name {
			case "target dial":
				postRaw(t, h, "/open", []byte(`{"target":"target","auth_token":"auth-private"}`), http.StatusBadGateway)
				hash = "unknown"
			case "target read":
				x := openRaw(t, h, "target", "auth-private")
				hash, token, secret = sidDigest(x.SessionID), x.DownToken, x.SessionSecret
				down := downRaw(t, h, x, x.DownToken, t.Context())
				requireFrame(t, down.Body, FramePing)
				release()
				_, _ = io.Copy(io.Discard, down.Body)
			case "stopped":
				x := openRaw(t, h, "target", "auth-private")
				hash, token, secret = sidDigest(x.SessionID), x.DownToken, x.SessionSecret
				s.Close()
			case "active close":
				x := openRaw(t, h, "target", "auth-private")
				hash, token, secret = sidDigest(x.SessionID), x.DownToken, x.SessionSecret
				postRaw(t, h, "/close/"+x.SessionID, appendFrame(authBody(t, x), FrameRST, nil), http.StatusOK)
			}
			e := sessionLog(t, hook, "server", nil)
			if e.Data["sid_hash"] != hash || e.Data["first_stage"] != tc.stage || e.Data["end_type"] != tc.kind ||
				(e.Level == log.InfoLevel) != (tc.kind == endTarget) {
				t.Fatalf("wrong cause: %v", e.Data)
			}
			requireLogRedaction(t, hook, private, "auth-private", token, secret, h.URL)
		})
	}
}

func TestSessionStatsReportsLiveCountersAndLimitsAbnormalInfo(t *testing.T) {
	hook := captureHTTPTunLogs(t)
	synctest.Test(t, func(t *testing.T) {
		cfg := SessionStatsConfig{Enabled: true, Interval: time.Second}
		r := newSessionReporter("server", cfg)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go r.run(ctx)
		active := r.begin()
		active.data(opDown, 123)
		time.Sleep(1100 * time.Millisecond)
		synctest.Wait()
		for range 3 {
			s := r.begin()
			s.seal(sessionCause{stage: "up_body", kind: endProtocol})
			var reports sync.WaitGroup
			for range 4 {
				reports.Go(func() { s.report() })
			}
			reports.Wait()
		}
		time.Sleep(time.Second)
		synctest.Wait()
		var live, limited bool
		var info, debug int
		for _, e := range hook.AllEntries() {
			switch e.Message {
			case "httptun session stats":
				live = live || e.Data["active"] == int64(1) && e.Data["down_bytes"] == uint64(123)
				limited = limited || e.Data["info_suppressed"] == uint64(2)
			case "httptun session ended":
				if e.Level == log.InfoLevel {
					info++
				} else if e.Level == log.DebugLevel {
					debug++
				}
			}
		}
		if !live || !limited || info != 1 || debug != 2 || r.active.Load() != 1 {
			t.Fatalf("live=%v limited=%v info=%d debug=%d active=%d", live, limited, info, debug, r.active.Load())
		}
		active.seal(sessionCause{stage: "session", kind: endStopped})
		active.report()
	})
}

func TestTypedHTTP2GoAwayClassificationRedactsDebugData(t *testing.T) {
	for _, tc := range []struct {
		code http2.ErrCode
		kind endKind
	}{{http2.ErrCodeNo, endGoAway}, {http2.ErrCodeInternal, endTransport}} {
		kind, detail := classifyHTTPError(&url.Error{
			Op: "Get", URL: "https://private.example/private-token",
			Err: http2.GoAwayError{ErrCode: tc.code, DebugData: "private-peer-debug-data"},
		})
		if kind != tc.kind || strings.Contains(detail, "private") {
			t.Fatalf("classification = %v, %q", kind, detail)
		}
	}
}
