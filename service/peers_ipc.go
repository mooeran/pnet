package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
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
	"syscall"
	"time"
	"unicode/utf8"

	log "github.com/sirupsen/logrus"
)

// peerStatusIPCVersion is the internal protocol version of the daemon-local
// status endpoint. Bumping it makes old clients fail explicitly instead of
// misparsing responses.
const peerStatusIPCVersion = 1

// maxPeerStatusIPCResponse is a deliberate hard safety limit on a single
// encoded status response (16 MiB). Larger registries fail explicitly rather
// than allocating without bound.
const maxPeerStatusIPCResponse = 16 << 20

const (
	peerStatusIPCPath    = "/v1/peers"
	peerStatusIPCTimeout = 2 * time.Second
)

var errPeerStatusIPCUnavailable = errors.New("peer status IPC unavailable")

var errPeerStatusIPCResponseTooLarge = errors.New("peer status IPC response too large")

// peerStatusUserCacheDir is injectable so tests never touch the real user
// cache directory. It matches os.UserCacheDir's signature.
var peerStatusUserCacheDir = os.UserCacheDir

type peerStatusEndpoint struct {
	Version int    `json:"version"`
	Address string `json:"address"`
	Token   string `json:"token"`
	PID     int    `json:"pid"`
}

type peerStatusIPCResponse struct {
	Version  int                `json:"version"`
	Snapshot peerStatusSnapshot `json:"snapshot"`
}

type peerStatusServer struct {
	listener  net.Listener
	httpSrv   *http.Server
	mux       *http.ServeMux
	token     string
	statePath string
	record    peerStatusEndpoint
}

// peerStatusResponseBuffer retains at most limit+1 bytes so the handler can
// detect an oversized encoded snapshot before writing any response body.
type peerStatusResponseBuffer struct {
	data  []byte
	limit int
}

type peerStatusJSONSizer struct {
	size     int
	limit    int
	overflow bool
}

func (s *peerStatusJSONSizer) add(n int) {
	if s.overflow {
		return
	}
	if n < 0 || n > s.limit-s.size {
		s.size = s.limit + 1
		s.overflow = true
		return
	}
	s.size += n
}

// addString counts encoding/json's default quoted-string representation
// without allocating a second copy of the string.
func (s *peerStatusJSONSizer) addString(value string) {
	s.add(2) // quotes
	for i := 0; i < len(value) && !s.overflow; {
		c := value[i]
		if c < utf8.RuneSelf {
			switch c {
			case '\\', '"', '\b', '\f', '\n', '\r', '\t':
				s.add(2)
			case '<', '>', '&':
				s.add(6)
			default:
				if c < 0x20 {
					s.add(6)
				} else {
					s.add(1)
				}
			}
			i++
			continue
		}
		r, width := utf8.DecodeRuneInString(value[i:])
		if r == utf8.RuneError && width == 1 {
			s.add(6)
		} else if r == '\u2028' || r == '\u2029' {
			s.add(6)
		} else {
			s.add(width)
		}
		i += width
	}
}

func (s *peerStatusJSONSizer) addStrings(values []string) {
	s.add(2) // brackets
	for i, value := range values {
		if i > 0 {
			s.add(1)
		}
		s.addString(value)
	}
}

func (s *peerStatusJSONSizer) addConnections(peers []peerConnSnapshot) {
	if peers == nil {
		s.add(4) // null
		return
	}
	s.add(2)
	for i, peer := range peers {
		if i > 0 {
			s.add(1)
		}
		s.add(len(`{"peerid":`))
		s.addString(peer.PeerID)
		if peer.PeerName != "" {
			s.add(len(`,"peername":`))
			s.addString(peer.PeerName)
		}
		if peer.Version != "" {
			s.add(len(`,"version":`))
			s.addString(peer.Version)
		}
		if len(peer.Groups) > 0 {
			s.add(len(`,"groups":`))
			s.addStrings(peer.Groups)
		}
		s.add(len(`,"conns":`))
		s.addConnectionDetails(peer.Conns)
		s.add(1)
	}
}

func (s *peerStatusJSONSizer) addConnectionDetails(conns []connSnapshot) {
	if conns == nil {
		s.add(4)
		return
	}
	s.add(2)
	for i, conn := range conns {
		if i > 0 {
			s.add(1)
		}
		s.add(len(`{"remote_addr":`))
		s.addString(conn.RemoteAddr)
		s.add(len(`,"local_addr":`))
		s.addString(conn.LocalAddr)
		s.add(len(`,"direction":`))
		s.addString(conn.Direction)
		s.add(len(`,"transport":`))
		s.addString(conn.Transport)
		s.add(len(`,"security":`))
		s.addString(conn.Security)
		s.add(len(`,"muxer":`))
		s.addString(conn.Muxer)
		s.add(1)
	}
}

func (s *peerStatusJSONSizer) addRegistry(records []registrySnapshot) {
	if records == nil {
		s.add(4)
		return
	}
	s.add(2)
	for i, record := range records {
		if i > 0 {
			s.add(1)
		}
		s.add(len(`{"peername":`))
		s.addString(record.PeerName)
		s.add(len(`,"peerid":`))
		s.addString(record.PeerID)
		if len(record.Groups) > 0 {
			s.add(len(`,"groups":`))
			s.addStrings(record.Groups)
		}
		if len(record.Addrs) > 0 {
			s.add(len(`,"addrs":`))
			s.addStrings(record.Addrs)
		}
		s.add(len(`,"expires_at":`))
		s.add(128) // conservative bound for time.Time.MarshalJSON
		s.add(1)
	}
}

// peerStatusResponseFitsLimit ensures encoding/json cannot build an
// unbounded intermediate response before the capped output buffer sees it.
func peerStatusResponseFitsLimit(snapshot peerStatusSnapshot, limit int) bool {
	s := peerStatusJSONSizer{limit: limit}
	s.add(len(`{"version":1,"snapshot":{"local_peername":`))
	s.addString(snapshot.LocalPeerName)
	s.add(len(`,"local_peerid":`))
	s.addString(snapshot.LocalPeerID)
	if snapshot.LocalVersion != "" {
		s.add(len(`,"local_version":`))
		s.addString(snapshot.LocalVersion)
	}
	if len(snapshot.LocalGroups) > 0 {
		s.add(len(`,"local_groups":`))
		s.addStrings(snapshot.LocalGroups)
	}
	s.add(len(`,"connected":`))
	s.addConnections(snapshot.Connected)
	s.add(len(`,"registry":`))
	s.addRegistry(snapshot.Registry)
	s.add(len(`,"collected_at":`))
	s.add(128) // conservative bound for time.Time.MarshalJSON
	s.add(3)   // snapshot close, envelope close, Encoder newline
	return !s.overflow
}

func (b *peerStatusResponseBuffer) Write(p []byte) (int, error) {
	remaining := b.limit + 1 - len(b.data)
	if remaining <= 0 {
		return 0, errPeerStatusIPCResponseTooLarge
	}
	if len(p) > remaining {
		p = p[:remaining]
	}
	data := make([]byte, len(b.data)+len(p))
	copy(data, b.data)
	copy(data[len(b.data):], p)
	b.data = data
	if len(b.data) > b.limit {
		return len(p), errPeerStatusIPCResponseTooLarge
	}
	return len(p), nil
}

// canonicalConfigPath returns the identity of a config file for state-file
// keying: absolute path with symlinks resolved when possible.
func canonicalConfigPath(configPath string) (string, error) {
	abs, err := filepath.Abs(configPath)
	if err != nil {
		return "", fmt.Errorf("resolve config path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	// Fall back to the cleaned absolute path when the file is absent or
	// symlink evaluation is unavailable on this platform.
	return filepath.Clean(abs), nil
}

func peerStatusStatePath(configPath string) (string, error) {
	canonical, err := canonicalConfigPath(configPath)
	if err != nil {
		return "", err
	}
	cacheDir, err := peerStatusUserCacheDir()
	if err != nil {
		return "", fmt.Errorf("resolve user cache dir: %w", err)
	}
	sum := sha256.Sum256([]byte(canonical))
	return filepath.Join(cacheDir, "pnet", "status", hex.EncodeToString(sum[:])+".json"), nil
}

// startPeerStatusServer binds an IPv4-loopback-only HTTP endpoint serving the
// daemon's peer status and publishes a private rendezvous record for it.
func startPeerStatusServer(configPath string, collect func() peerStatusSnapshot) (*peerStatusServer, error) {
	statePath, err := peerStatusStatePath(configPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return nil, fmt.Errorf("create status state dir: %w", err)
	}
	// Best-effort enforcement; some platforms/filesystems ignore modes.
	_ = os.Chmod(filepath.Dir(statePath), 0o700)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen status endpoint: %w", err)
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		listener.Close()
		return nil, fmt.Errorf("generate status token: %w", err)
	}
	s := &peerStatusServer{
		listener:  listener,
		token:     hex.EncodeToString(tokenBytes),
		statePath: statePath,
		record: peerStatusEndpoint{
			Version: peerStatusIPCVersion,
			Address: listener.Addr().String(),
			Token:   hex.EncodeToString(tokenBytes),
			PID:     os.Getpid(),
		},
	}
	mux := http.NewServeMux()
	s.mux = mux
	mux.HandleFunc(peerStatusIPCPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		snapshot := collect()
		if !peerStatusResponseFitsLimit(snapshot, maxPeerStatusIPCResponse) {
			http.Error(w, "peer status exceeds response limit", http.StatusInternalServerError)
			return
		}
		body := peerStatusResponseBuffer{limit: maxPeerStatusIPCResponse}
		err := json.NewEncoder(&body).Encode(peerStatusIPCResponse{
			Version:  peerStatusIPCVersion,
			Snapshot: snapshot,
		})
		if errors.Is(err, errPeerStatusIPCResponseTooLarge) || len(body.data) > maxPeerStatusIPCResponse {
			http.Error(w, "peer status exceeds response limit", http.StatusInternalServerError)
			return
		}
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Connection", "close")
		w.Write(body.data) //nolint:errcheck // best-effort response write
	})
	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		MaxHeaderBytes:    4 << 10,
	}
	if err := s.publish(); err != nil {
		listener.Close()
		return nil, err
	}
	go func() {
		if err := s.httpSrv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.WithError(err).Warn("pnet peers status endpoint stopped unexpectedly")
		}
	}()
	return s, nil
}

func (s *peerStatusServer) authorized(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	return strings.HasPrefix(auth, prefix) &&
		subtle.ConstantTimeCompare([]byte(auth[len(prefix):]), []byte(s.token)) == 1
}

// Handle mounts an additional daemon-local handler behind the same bearer
// token (used by `pnet enroll ...` admin commands).
func (s *peerStatusServer) Handle(pattern string, handler http.Handler) {
	s.mux.Handle(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
}

// publish atomically installs the state record. A reachable, authenticated
// existing record means another daemon is already active for this config.
func (s *peerStatusServer) publish() error {
	if err := probePeerStatusRecordActive(s.statePath); err == errPeerStatusActive {
		return fmt.Errorf("peer status endpoint already active for this config")
	} else if err != nil && !errors.Is(err, errPeerStatusNoRecord) && !errors.Is(err, errPeerStatusStale) {
		return err
	}
	data, err := json.Marshal(s.record)
	if err != nil {
		return fmt.Errorf("encode status state: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.statePath), ".status-*.tmp")
	if err != nil {
		return fmt.Errorf("create status state temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod status state: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write status state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close status state: %w", err)
	}
	if err := os.Rename(tmpName, s.statePath); err != nil {
		// Some platforms/filesystems (notably Windows) cannot atomically
		// replace an existing file via rename. Fall back to a guarded
		// remove+rename: re-probe so an endpoint that became active after
		// the initial probe is not clobbered.
		if err := probePeerStatusRecordActive(s.statePath); err == errPeerStatusActive {
			return fmt.Errorf("peer status endpoint already active for this config")
		} else if err != nil && !errors.Is(err, errPeerStatusNoRecord) && !errors.Is(err, errPeerStatusStale) {
			return err
		}
		if rmErr := os.Remove(s.statePath); rmErr != nil && !os.IsNotExist(rmErr) {
			return fmt.Errorf("replace status state: %w", rmErr)
		}
		if err := os.Rename(tmpName, s.statePath); err != nil {
			return fmt.Errorf("publish status state: %w", err)
		}
	}
	return os.Chmod(s.statePath, 0o600)
}

var (
	errPeerStatusNoRecord = errors.New("no peer status state record")
	errPeerStatusStale    = errors.New("peer status state record is stale")
	errPeerStatusActive   = errors.New("peer status endpoint is active")
)

// probePeerStatusReportActive reports whether the record at statePath, if
// present, is backed by a reachable authenticated endpoint.
func probePeerStatusRecordActive(statePath string) error {
	existing, err := readPeerStatusEndpoint(statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return errPeerStatusNoRecord
		}
		// Unreadable/malformed records are treated as stale so a restart can
		// reclaim them, mirroring the client's stale classification.
		return errPeerStatusStale
	}
	probeCtx, cancel := context.WithTimeout(context.Background(), peerStatusIPCTimeout)
	defer cancel()
	if _, err := queryPeerStatusEndpoint(probeCtx, existing); err == nil {
		return errPeerStatusActive
	}
	return errPeerStatusStale
}

// Close stops the endpoint and removes the state record, but only if it still
// belongs to this server (address+token match) so a slow shutdown cannot
// delete a newer daemon's record. Cleanup is bounded by ctx.
func (s *peerStatusServer) Close(ctx context.Context) error {
	var firstErr error
	if err := s.httpSrv.Shutdown(ctx); err != nil {
		_ = s.httpSrv.Close()
		firstErr = err
	}
	s.listener.Close() //nolint:errcheck // already handled via Shutdown/Close
	if current, err := readPeerStatusEndpoint(s.statePath); err == nil &&
		current.Address == s.record.Address && current.Token == s.record.Token {
		if err := os.Remove(s.statePath); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func readPeerStatusEndpoint(statePath string) (peerStatusEndpoint, error) {
	var record peerStatusEndpoint
	if err := validatePeerStatusStateFileMode(statePath); err != nil {
		return record, err
	}
	data, err := os.ReadFile(statePath)
	if err != nil {
		return record, err
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return record, fmt.Errorf("parse status state %s: %w", statePath, err)
	}
	return record, nil
}

// validatePeerStatusStateFileMode rejects state files that are readable by
// group/other before their bearer token is used. Windows relies on profile
// ACLs instead of mode bits, so it is exempt.
func validatePeerStatusStateFileMode(statePath string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(statePath)
	if err != nil {
		return err
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("peer status state file %s has insecure mode %o (want 0600)", statePath, perm)
	}
	return nil
}

// isPeerStatusNetErr reports whether err is a genuine connect/unreachable
// failure or a network/context timeout: availability, not corruption. It must
// be narrow because *url.Error itself satisfies net.Error for every client
// failure, including malformed HTTP responses.
func isPeerStatusNetErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	if isPeerStatusEOF(err) {
		// Connection closed before any HTTP data arrived: a dying daemon.
		return true
	}
	if isPeerStatusHTTPProtocolErr(err) {
		return false
	}
	// Unwrap *url.Error/*net.OpError chains and classify the root cause.
	for err != nil {
		switch typed := err.(type) {
		case *net.OpError:
			if typed.Timeout() {
				return true
			}
			return isPeerStatusRefused(typed.Err)
		case *net.DNSError:
			return true
		default:
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return true
			}
		}
		err = errors.Unwrap(err)
	}
	return false
}

// isPeerStatusRefused reports unreachable-style socket errors.
func isPeerStatusRefused(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE)
}

// isPeerStatusEOF reports connection-terminated-without-data conditions.
func isPeerStatusEOF(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// isPeerStatusHTTPProtocolErr reports errors the HTTP client raises for a
// response that violates the protocol (e.g. "malformed HTTP status code").
func isPeerStatusHTTPProtocolErr(err error) bool {
	if strings.Contains(err.Error(), "malformed HTTP") {
		return true
	}
	var protoErr *http.ProtocolError
	return errors.As(err, &protoErr)
}

// queryPeerStatusIPC asks the daemon that owns configPath for its current
// peer status snapshot. Genuine absence of an endpoint is reported as
// errPeerStatusIPCUnavailable; protocol, authentication, and data errors are
// hard errors.
func queryPeerStatusIPC(ctx context.Context, configPath string) (peerStatusSnapshot, error) {
	statePath, err := peerStatusStatePath(configPath)
	if err != nil {
		return peerStatusSnapshot{}, err
	}
	record, err := readPeerStatusEndpoint(statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return peerStatusSnapshot{}, errPeerStatusIPCUnavailable
		}
		return peerStatusSnapshot{}, err
	}
	return queryPeerStatusEndpoint(ctx, record)
}

func queryPeerStatusEndpoint(ctx context.Context, record peerStatusEndpoint) (peerStatusSnapshot, error) {
	if record.Version != peerStatusIPCVersion {
		return peerStatusSnapshot{}, fmt.Errorf("peer status IPC version mismatch: state=%d supported=%d", record.Version, peerStatusIPCVersion)
	}
	host, _, err := net.SplitHostPort(record.Address)
	if err != nil {
		return peerStatusSnapshot{}, fmt.Errorf("invalid peer status address %q: %w", record.Address, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return peerStatusSnapshot{}, fmt.Errorf("peer status address %q is not loopback", record.Address)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+record.Address+peerStatusIPCPath, nil)
	if err != nil {
		return peerStatusSnapshot{}, fmt.Errorf("build peer status request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+record.Token)
	client := &http.Client{
		Timeout: peerStatusIPCTimeout,
		Transport: &http.Transport{
			Proxy:       nil, // never route local IPC through a proxy
			DialContext: (&net.Dialer{Timeout: peerStatusIPCTimeout}).DialContext,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		if isPeerStatusNetErr(err) || (isPeerStatusEOF(err) && !isPeerStatusHTTPProtocolErr(err)) {
			return peerStatusSnapshot{}, errPeerStatusIPCUnavailable
		}
		// Anything else (malformed HTTP response, protocol corruption) is a
		// hard error and must not silently trigger network fallback.
		return peerStatusSnapshot{}, fmt.Errorf("peer status IPC request failed: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return peerStatusSnapshot{}, fmt.Errorf("peer status IPC authentication rejected")
	case http.StatusNotFound:
		return peerStatusSnapshot{}, fmt.Errorf("peer status IPC endpoint not served")
	default:
		return peerStatusSnapshot{}, fmt.Errorf("peer status IPC status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPeerStatusIPCResponse+1))
	if err != nil {
		// Once a full HTTP 200 header arrived, any body error (including
		// truncation against the declared Content-Length) is corruption of a
		// known-present endpoint: a hard error, never fallback.
		return peerStatusSnapshot{}, fmt.Errorf("read peer status IPC response: %w", err)
	}
	if len(body) > maxPeerStatusIPCResponse {
		return peerStatusSnapshot{}, fmt.Errorf("peer status IPC response exceeds %d bytes", maxPeerStatusIPCResponse)
	}
	var envelope peerStatusIPCResponse
	if err := json.Unmarshal(body, &envelope); err != nil {
		return peerStatusSnapshot{}, fmt.Errorf("decode peer status IPC response: %w", err)
	}
	if envelope.Version != peerStatusIPCVersion {
		return peerStatusSnapshot{}, fmt.Errorf("peer status IPC version mismatch: response=%d supported=%d", envelope.Version, peerStatusIPCVersion)
	}
	return envelope.Snapshot, nil
}
