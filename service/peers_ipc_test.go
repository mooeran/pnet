package service

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func withPeerStatusCacheDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := peerStatusUserCacheDir
	peerStatusUserCacheDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { peerStatusUserCacheDir = old })
	return dir
}

func fixedSnapshot() peerStatusSnapshot {
	return peerStatusSnapshot{
		LocalPeerName: "root",
		LocalPeerID:   "12D3KooRoot",
		Registry: []registrySnapshot{{
			PeerName: "child",
			PeerID:   "12D3KooChild",
			Addrs:    []string{"/ip4/10.0.0.2/tcp/4101"},
		}},
		CollectedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

func TestPeerStatusIPCRoundTrip(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	if err := os.WriteFile(configPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := fixedSnapshot()
	server, err := startPeerStatusServer(configPath, func() peerStatusSnapshot { return want })
	if err != nil {
		t.Fatalf("startPeerStatusServer: %v", err)
	}
	defer server.Close(context.Background())

	got, err := queryPeerStatusIPC(context.Background(), configPath)
	if err != nil {
		t.Fatalf("queryPeerStatusIPC: %v", err)
	}
	if got.LocalPeerName != want.LocalPeerName || len(got.Registry) != 1 || got.Registry[0].PeerName != "child" {
		t.Fatalf("round trip snapshot mismatch: %+v", got)
	}
}

func TestPeerStatusIPCCloseRemovesState(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	os.WriteFile(configPath, []byte("{}"), 0o600) //nolint:errcheck
	server, err := startPeerStatusServer(configPath, fixedSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	statePath, err := peerStatusStatePath(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state file missing while running: %v", err)
	}
	if err := server.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("state file not removed after Close: %v", err)
	}
	// After close, the endpoint is unavailable (not a hard error).
	if _, err := queryPeerStatusIPC(context.Background(), configPath); !errors.Is(err, errPeerStatusIPCUnavailable) {
		t.Fatalf("want unavailable after close, got %v", err)
	}
}

func TestPeerStatusIPCCloseSkipsForeignState(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	os.WriteFile(configPath, []byte("{}"), 0o600) //nolint:errcheck
	server, err := startPeerStatusServer(configPath, fixedSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(context.Background())
	statePath, err := peerStatusStatePath(configPath)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a newer daemon replacing the record.
	foreign, err := json.Marshal(peerStatusEndpoint{Version: 1, Address: "127.0.0.1:1", Token: "other", PID: 999})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("foreign state record must not be removed: %v", err)
	}
}

func TestPeerStatusIPCDuplicateActive(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	os.WriteFile(configPath, []byte("{}"), 0o600) //nolint:errcheck
	first, err := startPeerStatusServer(configPath, fixedSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close(context.Background())
	if _, err := startPeerStatusServer(configPath, fixedSnapshot); err == nil {
		t.Fatal("second daemon with same config must fail with already-active error")
	} else if !strings.Contains(err.Error(), "already active") {
		t.Fatalf("want already-active error, got %v", err)
	}
}

func TestPeerStatusIPCStaleStateRecovery(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	os.WriteFile(configPath, []byte("{}"), 0o600) //nolint:errcheck
	statePath, err := peerStatusStatePath(configPath)
	if err != nil {
		t.Fatal(err)
	}
	// Crash-stale record pointing at a dead ephemeral port.
	stale, _ := json.Marshal(peerStatusEndpoint{Version: 1, Address: "127.0.0.1:1", Token: "dead", PID: 123})
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	// Query classifies it as unavailable.
	if _, err := queryPeerStatusIPC(context.Background(), configPath); !errors.Is(err, errPeerStatusIPCUnavailable) {
		t.Fatalf("stale state must be unavailable, got %v", err)
	}
	// New daemon reclaims it.
	server, err := startPeerStatusServer(configPath, fixedSnapshot)
	if err != nil {
		t.Fatalf("start over stale state: %v", err)
	}
	defer server.Close(context.Background())
}

func TestPeerStatusIPCNoStateUnavailable(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	os.WriteFile(configPath, []byte("{}"), 0o600) //nolint:errcheck
	if _, err := queryPeerStatusIPC(context.Background(), configPath); !errors.Is(err, errPeerStatusIPCUnavailable) {
		t.Fatalf("want unavailable, got %v", err)
	}
}

func TestPeerStatusIPCWrongToken(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	os.WriteFile(configPath, []byte("{}"), 0o600) //nolint:errcheck
	server, err := startPeerStatusServer(configPath, fixedSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(context.Background())

	record, err := readPeerStatusEndpoint(mustStatePath(t, configPath))
	if err != nil {
		t.Fatal(err)
	}
	record.Token = "wrong-token"
	if _, err := queryPeerStatusEndpoint(context.Background(), record); err == nil || errors.Is(err, errPeerStatusIPCUnavailable) {
		t.Fatalf("wrong token must be a hard auth error, got %v", err)
	}
}

func TestPeerStatusIPCVersionMismatchRecord(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	os.WriteFile(configPath, []byte("{}"), 0o600) //nolint:errcheck
	server, err := startPeerStatusServer(configPath, fixedSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(context.Background())

	record, err := readPeerStatusEndpoint(mustStatePath(t, configPath))
	if err != nil {
		t.Fatal(err)
	}
	record.Version = peerStatusIPCVersion + 1
	if _, err := queryPeerStatusEndpoint(context.Background(), record); err == nil || !strings.Contains(err.Error(), "version mismatch") {
		t.Fatalf("want version mismatch error, got %v", err)
	}
}

func TestPeerStatusIPCNonLoopbackRejected(t *testing.T) {
	record := peerStatusEndpoint{Version: 1, Address: "10.0.0.5:1234", Token: "x"}
	if _, err := queryPeerStatusEndpoint(context.Background(), record); err == nil || !strings.Contains(err.Error(), "not loopback") {
		t.Fatalf("want non-loopback error, got %v", err)
	}
}

func TestPeerStatusIPCMalformedResponse(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	os.WriteFile(configPath, []byte("{}"), 0o600) //nolint:errcheck
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/peers", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, "not-json{")
	})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, mux) //nolint:errcheck // test server

	record := peerStatusEndpoint{Version: 1, Address: ln.Addr().String(), Token: "x"}
	if _, err := queryPeerStatusEndpoint(context.Background(), record); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("want decode error, got %v", err)
	}
}

func TestPeerStatusIPCResponseVersionEnvelopeMismatch(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	os.WriteFile(configPath, []byte("{}"), 0o600) //nolint:errcheck
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/peers", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"version":99,"snapshot":{}}`)
	})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, mux) //nolint:errcheck // test server

	record := peerStatusEndpoint{Version: 1, Address: ln.Addr().String(), Token: "x"}
	if _, err := queryPeerStatusEndpoint(context.Background(), record); err == nil || !strings.Contains(err.Error(), "version mismatch") {
		t.Fatalf("want envelope version mismatch, got %v", err)
	}
}

func TestPeerStatusIPCConfigPathKeying(t *testing.T) {
	withPeerStatusCacheDir(t)
	dir := t.TempDir()
	a := filepath.Join(dir, "pnet.yml")
	os.WriteFile(a, []byte("{}"), 0o600) //nolint:errcheck
	link := filepath.Join(dir, "link.yml")
	if err := os.Symlink(a, link); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	pa, err := peerStatusStatePath(a)
	if err != nil {
		t.Fatal(err)
	}
	pl, err := peerStatusStatePath(link)
	if err != nil {
		t.Fatal(err)
	}
	if pa != pl {
		t.Fatalf("symlinked config must key the same state file: %s vs %s", pa, pl)
	}
	other := filepath.Join(dir, "other.yml")
	os.WriteFile(other, []byte("{}"), 0o600) //nolint:errcheck
	po, err := peerStatusStatePath(other)
	if err != nil {
		t.Fatal(err)
	}
	if po == pa {
		t.Fatal("different configs must key different state files")
	}
}

func TestPeerStatusIPCStateFilePermissions(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	os.WriteFile(configPath, []byte("{}"), 0o600) //nolint:errcheck
	server, err := startPeerStatusServer(configPath, fixedSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(context.Background())
	statePath := mustStatePath(t, configPath)
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode=%v, want 0600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(statePath))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode=%v, want 0700", dirInfo.Mode().Perm())
	}
}

func TestPeerStatusIPCOversizeResponse(t *testing.T) {
	withPeerStatusCacheDir(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if err := readPeerStatusTestRequest(conn); err != nil {
			return
		}
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", 512<<20)
		chunk := make([]byte, 64<<10)
		for {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	}()
	record := peerStatusEndpoint{Version: 1, Address: ln.Addr().String(), Token: "x"}
	// Cap the test runtime; the size cap must trip before this deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err = queryPeerStatusEndpoint(ctx, record)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("want oversize error, got %v", err)
	}
}

func TestPeerStatusIPCServerRejectsOversizeResponseAndRecovers(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	if err := os.WriteFile(configPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server, err := startPeerStatusServer(configPath, func() peerStatusSnapshot {
		if calls.Add(1) == 1 {
			return peerStatusSnapshot{
				LocalPeerName: "root",
				Registry: []registrySnapshot{{
					PeerName: "oversized",
					Addrs:    []string{strings.Repeat("x", maxPeerStatusIPCResponse)},
				}},
			}
		}
		return fixedSnapshot()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(context.Background())

	req, err := http.NewRequest(http.MethodGet, "http://"+server.record.Address+peerStatusIPCPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+server.record.Token)
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("oversized snapshot status=%d, want %d", resp.StatusCode, http.StatusInternalServerError)
	}
	if len(body) > maxPeerStatusIPCResponse {
		t.Fatalf("oversized rejection body=%d bytes, limit=%d", len(body), maxPeerStatusIPCResponse)
	}

	got, err := queryPeerStatusEndpoint(context.Background(), server.record)
	if err != nil {
		t.Fatalf("endpoint did not recover after oversized response: %v", err)
	}
	if got.LocalPeerName != "root" || len(got.Registry) != 1 || got.Registry[0].PeerName != "child" {
		t.Fatalf("unexpected recovery snapshot: %+v", got)
	}
}

func TestPeerStatusIPCTruncatedBodyHardError(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if err := readPeerStatusTestRequest(conn); err != nil {
			return
		}
		// Declared Content-Length exceeds what is actually sent: the body
		// read ends in an unexpected EOF after HTTP 200.
		fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"version\":1,")
	}()
	record := peerStatusEndpoint{Version: 1, Address: ln.Addr().String(), Token: "x"}
	snapshot, err := queryPeerStatusEndpoint(context.Background(), record)
	if err == nil {
		t.Fatalf("truncated body must be a hard error, got snapshot %+v", snapshot)
	}
	if errors.Is(err, errPeerStatusIPCUnavailable) {
		t.Fatalf("truncated body must not be classified unavailable: %v", err)
	}
	if !strings.Contains(err.Error(), "read peer status IPC response") {
		t.Fatalf("want body read error, got %v", err)
	}
}

func TestPeerStatusIPCMalformedHTTPHardError(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if err := readPeerStatusTestRequest(conn); err != nil {
			return
		}
		// Not valid HTTP at all; the client must report a protocol error,
		// not classify the endpoint as unavailable.
		fmt.Fprint(conn, "GARBAGE NOT HTTP\r\n\r\ntrailing bytes")
	}()
	record := peerStatusEndpoint{Version: 1, Address: ln.Addr().String(), Token: "x"}
	snapshot, err := queryPeerStatusEndpoint(context.Background(), record)
	if err == nil {
		t.Fatalf("malformed HTTP must be a hard error, got snapshot %+v", snapshot)
	}
	if errors.Is(err, errPeerStatusIPCUnavailable) {
		t.Fatalf("malformed HTTP must not be classified unavailable: %v", err)
	}
}

func TestPeerStatusIPCInsecureStateModeRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not the access-control mechanism on Windows")
	}
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	os.WriteFile(configPath, []byte("{}"), 0o600) //nolint:errcheck
	statePath := mustStatePath(t, configPath)
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	record, err := json.Marshal(peerStatusEndpoint{Version: 1, Address: "127.0.0.1:1", Token: "x", PID: 1})
	if err != nil {
		t.Fatal(err)
	}
	// World-readable state file: the bearer token must not be used.
	if err := os.WriteFile(statePath, record, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(statePath, 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 == 0 {
		t.Fatalf("test did not create an insecure state mode: %o", info.Mode().Perm())
	}
	_, err = queryPeerStatusIPC(context.Background(), configPath)
	if err == nil || errors.Is(err, errPeerStatusIPCUnavailable) {
		t.Fatalf("insecure mode must be a hard error, got %v", err)
	}
	if !strings.Contains(err.Error(), "insecure mode") {
		t.Fatalf("want insecure mode error, got %v", err)
	}
}

func TestPeerStatusIPCReplaceStaleRecord(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := filepath.Join(t.TempDir(), "pnet.yml")
	os.WriteFile(configPath, []byte("{}"), 0o600) //nolint:errcheck
	statePath := mustStatePath(t, configPath)
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	// Simulate a pre-existing record that rename cannot atomically replace
	// (Windows) by pre-creating the state file; on Unix rename replaces it,
	// and the guarded remove+rename fallback path must also succeed.
	stale, err := json.Marshal(peerStatusEndpoint{Version: 1, Address: "127.0.0.1:1", Token: "dead", PID: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	server, err := startPeerStatusServer(configPath, fixedSnapshot)
	if err != nil {
		t.Fatalf("publish over existing record: %v", err)
	}
	defer server.Close(context.Background())
	got, err := queryPeerStatusIPC(context.Background(), configPath)
	if err != nil {
		t.Fatalf("query after replacement: %v", err)
	}
	if got.LocalPeerName != "root" {
		t.Fatalf("replacement record not served: %+v", got)
	}
}

func TestPeerStatusJSONSizerIncludesVersions(t *testing.T) {
	base := peerStatusSnapshot{
		LocalPeerName: "root",
		LocalPeerID:   "12D3KooRoot",
		LocalGroups:   []string{"ops"},
		Connected: []peerConnSnapshot{{
			PeerID:   "12D3KooChild",
			PeerName: "child",
			Groups:   []string{"ops"},
			Conns: []connSnapshot{{
				RemoteAddr: "/ip4/10.0.0.2/udp/4101/quic-v1",
				LocalAddr:  "/ip4/10.0.0.1/udp/4001/quic-v1",
				Direction:  "Inbound",
				Transport:  "quic-v1",
				Security:   "tls",
				Muxer:      "quic",
			}},
		}},
		CollectedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	withVers := base
	withVers.LocalVersion = "v1.2.2.123456+abcdef0"
	withVers.Connected = append([]peerConnSnapshot(nil), base.Connected...)
	withVers.Connected[0].Version = "v1.2.1.498855+99e241b"

	raw, err := json.Marshal(peerStatusIPCResponse{Version: peerStatusIPCVersion, Snapshot: withVers})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if peerStatusResponseFitsLimit(withVers, len(raw)-1) {
		t.Fatalf("peerStatusResponseFitsLimit accepted limit=%d < actual=%d", len(raw)-1, len(raw))
	}
	// Exact bound check: adding LocalVersion and Connected[0].Version must raise
	// the minimum fitting limit compared to the version-less snapshot.
	minFit := func(s peerStatusSnapshot) int {
		lo, hi := 0, len(raw)+512
		for lo < hi {
			mid := (lo + hi) / 2
			if peerStatusResponseFitsLimit(s, mid) {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		return lo
	}
	baseMin := minFit(base)
	versMin := minFit(withVers)
	if versMin < len(raw) {
		t.Fatalf("sizer min fit=%d < actual marshaled=%d", versMin, len(raw))
	}
	wantDelta := len(`,"local_version":""`) + len(withVers.LocalVersion) + len(`,"version":""`) + len(withVers.Connected[0].Version)
	if versMin-baseMin != wantDelta {
		t.Fatalf("version size delta=%d, want %d (baseMin=%d versMin=%d)", versMin-baseMin, wantDelta, baseMin, versMin)
	}
}

func mustStatePath(t *testing.T, configPath string) string {
	t.Helper()
	statePath, err := peerStatusStatePath(configPath)
	if err != nil {
		t.Fatal(err)
	}
	return statePath
}

func readPeerStatusTestRequest(conn net.Conn) error {
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return err
	}
	return req.Body.Close()
}
