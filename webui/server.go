package webui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"pnet/config"
	"pnet/enroll"

	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

//go:embed assets/index.html assets/style.css assets/app.js
var embeddedAssets embed.FS

const (
	sessionCookieName    = "pnet_webui_session"
	csrfHeaderName       = "X-Requested-With"
	csrfHeaderValue      = "pnet-webui"
	maxActiveSessions    = 256
	loginFailuresPerMin  = 10
	loginFailureWindow   = time.Minute
	maxLoginTrackedIPs   = 4096
	maxConcurrentBcrypt  = 4
	maxBcryptPasswordLen = 72
	maxJSONBodyBytes     = 64 << 10
	maxPathActionBytes   = 1 << 10
	maxYAMLBodyBytes     = 1 << 20
	pingTimeout          = 5 * time.Second
	groupTemplateDirName = "_groups"
	aclFileName          = "_acl.yml"
	redactedPlaceholder  = "[REDACTED]"
	cspPolicy            = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'"
)

var validConfigNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ValidateConfigName returns true iff name is a safe config/peer/group basename.
// Dots and underscores are allowed for hierarchical peernames and group names
// (e.g. "node.example.test", "node_test"), while traversal sequences (".."), path
// separators, leading punctuation, and trailing dots are rejected.
func ValidateConfigName(name string) bool {
	if !validConfigNameRe.MatchString(name) {
		return false
	}
	return !strings.Contains(name, "..") && !strings.HasSuffix(name, ".")
}

type sessionEntry struct {
	createdAt time.Time
	expiresAt time.Time
}

type loginRateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string]*loginWindow
}

type loginWindow struct {
	start    time.Time
	attempts int
}

func newLoginRateLimiter(limit int, window time.Duration) *loginRateLimiter {
	return &loginRateLimiter{
		limit:   limit,
		window:  window,
		entries: make(map[string]*loginWindow),
	}
}

// reserveAttempt atomically checks and reserves one login attempt slot before
// credential verification so concurrent bursts cannot bypass the per-IP cap.
func (l *loginRateLimiter) reserveAttempt(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) >= maxLoginTrackedIPs {
		for k, v := range l.entries {
			if now.Sub(v.start) >= l.window {
				delete(l.entries, k)
			}
		}
		if len(l.entries) >= maxLoginTrackedIPs {
			l.entries = make(map[string]*loginWindow)
		}
	}
	w := l.entries[ip]
	if w == nil || now.Sub(w.start) >= l.window {
		l.entries[ip] = &loginWindow{start: now, attempts: 1}
		return true
	}
	if w.attempts >= l.limit {
		return false
	}
	w.attempts++
	return true
}

func (l *loginRateLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, ip)
}

// Server serves the embedded Headplane-style Web UI and authenticated REST API.
type Server struct {
	cfg          config.WebUIConfig
	sessionTTL   time.Duration
	backend      Backend
	handler      http.Handler
	httpSrv      *http.Server
	sessionsMu   sync.Mutex
	sessions     map[string]sessionEntry
	loginLimiter *loginRateLimiter
	bcryptSem    chan struct{}
	shutdownOnce sync.Once
	shutdownDone chan struct{}
	now          func() time.Time
}

// NewServer constructs a configured Web UI server.
func NewServer(cfg config.WebUIConfig, backend Backend) (*Server, error) {
	checkCfg := cfg
	checkCfg.Enabled = true
	if err := checkCfg.Validate(); err != nil {
		return nil, err
	}
	if backend == nil {
		return nil, fmt.Errorf("webui: backend is required")
	}
	s := &Server{
		cfg:          cfg,
		sessionTTL:   cfg.SessionTTLValue(),
		backend:      backend,
		sessions:     make(map[string]sessionEntry),
		loginLimiter: newLoginRateLimiter(loginFailuresPerMin, loginFailureWindow),
		bcryptSem:    make(chan struct{}, maxConcurrentBcrypt),
		shutdownDone: make(chan struct{}),
		now:          time.Now,
	}
	s.handler = s.buildHandler()
	return s, nil
}

// Handler returns the HTTP handler (useful for httptest).
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Serve runs the HTTP server on ln and shuts down cleanly when ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.httpSrv = &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.WithError(err).Warn("webui: server stopped unexpectedly")
		}
	}()
	go func() {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = s.Shutdown(shutdownCtx)
		case <-s.shutdownDone:
		}
	}()
	log.WithField("listen", ln.Addr().String()).Info("webui: server started")
	return nil
}

// Shutdown gracefully closes the underlying HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.shutdownOnce.Do(func() {
		close(s.shutdownDone)
	})
	if s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Shutdown(ctx)
}

// AuthModes returns the configured authentication mode names.
func AuthModes(cfg config.WebUIConfig) []string {
	modes := make([]string, 0, 2)
	if strings.TrimSpace(cfg.PasswordHash) != "" {
		modes = append(modes, "password")
	}
	if strings.TrimSpace(cfg.Token) != "" {
		modes = append(modes, "token")
	}
	return modes
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)

	mux.HandleFunc("GET /api/v1/overview", s.handleOverview)
	mux.HandleFunc("GET /api/v1/nodes", s.handleNodes)
	mux.HandleFunc("POST /api/v1/nodes/{peername}/connections", s.handleNodeConnections)
	mux.HandleFunc("POST /api/v1/nodes/{peername}/connection-pair", s.handleNodeConnectionPair)
	mux.HandleFunc("GET /api/v1/nodes/{peername}/path-status", s.handlePathStatus)
	mux.HandleFunc("POST /api/v1/nodes/{peername}/path-actions", s.handlePathAction)
	mux.HandleFunc("GET /api/v1/nodes/{peername}/path-history", s.handlePathHistory)
	mux.HandleFunc("POST /api/v1/nodes/{peername}/ping", s.handlePingNode)
	mux.HandleFunc("PUT /api/v1/nodes/{peername}/groups", s.handleUpdateNodeGroups)
	mux.HandleFunc("PUT /api/v1/nodes/{peername}/peername", s.handleRenameNodePeer)
	mux.HandleFunc("PUT /api/v1/nodes/{peername}/display-name", s.handleSetNodeDisplayName)

	mux.HandleFunc("GET /api/v1/enroll/state", s.handleEnrollState)
	mux.HandleFunc("POST /api/v1/enroll/approve", s.handleEnrollApprove)
	mux.HandleFunc("POST /api/v1/enroll/reject", s.handleEnrollReject)
	mux.HandleFunc("POST /api/v1/enroll/revoke", s.handleEnrollRevoke)
	mux.HandleFunc("POST /api/v1/enroll/authkeys", s.handleEnrollCreateAuthKey)
	mux.HandleFunc("DELETE /api/v1/enroll/authkeys/{id}", s.handleEnrollDeleteAuthKey)

	mux.HandleFunc("GET /api/v1/binary", s.handleDownloadBinary)

	mux.HandleFunc("GET /api/v1/configs", s.handleConfigsList)
	mux.HandleFunc("POST /api/v1/configs/validate", s.handleConfigsValidate)
	mux.HandleFunc("POST /api/v1/configs/group/{name}/apply", s.handleConfigsApplyGroup)
	mux.HandleFunc("GET /api/v1/configs/{scope}/{name}", s.handleConfigsRead)
	mux.HandleFunc("PUT /api/v1/configs/{scope}/{name}", s.handleConfigsWrite)
	mux.HandleFunc("DELETE /api/v1/configs/{scope}/{name}", s.handleConfigsDelete)

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeAPIError(w, http.StatusNotFound, "not found")
	})

	assets := prepareStaticAssets(embeddedAssets)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.serveStaticAsset(w, r, assets)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			if !s.enforceAPIProtection(w, r) {
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", cspPolicy)
}

type preparedStaticAssets struct {
	indexHTML []byte
	styleCSS  []byte
	stylePath string
	appJS     []byte
	appPath   string
}

func shortAssetHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:6])
}

func prepareStaticAssets(fsys fs.FS) *preparedStaticAssets {
	sub, err := fs.Sub(fsys, "assets")
	if err != nil {
		return &preparedStaticAssets{}
	}
	indexRaw, _ := fs.ReadFile(sub, "index.html")
	styleRaw, _ := fs.ReadFile(sub, "style.css")
	appRaw, _ := fs.ReadFile(sub, "app.js")

	styleHash := shortAssetHash(styleRaw)
	appHash := shortAssetHash(appRaw)
	stylePath := "/assets/style." + styleHash + ".css"
	appPath := "/assets/app." + appHash + ".js"

	// Inject content-hashed asset paths so CDNs/proxies (including those that
	// strip query strings from cache keys) never pair a new HTML shell with a
	// stale CSS/JS asset after an upgrade.
	html := string(indexRaw)
	html = strings.Replace(html, `href="/style.css"`, `href="`+stylePath+`"`, 1)
	html = strings.Replace(html, `src="/app.js"`, `src="`+appPath+`"`, 1)

	return &preparedStaticAssets{
		indexHTML: []byte(html),
		styleCSS:  styleRaw,
		stylePath: stylePath,
		appJS:     appRaw,
		appPath:   appPath,
	}
}

func (s *Server) serveStaticAsset(w http.ResponseWriter, r *http.Request, assets *preparedStaticAssets) {
	var (
		data         []byte
		contentType  string
		cacheControl string
	)
	switch r.URL.Path {
	case "/", "/index.html":
		data = assets.indexHTML
		contentType = "text/html; charset=utf-8"
		cacheControl = "no-store"
	case assets.stylePath:
		data = assets.styleCSS
		contentType = "text/css; charset=utf-8"
		cacheControl = "public, max-age=31536000, immutable"
	case assets.appPath:
		data = assets.appJS
		contentType = "application/javascript; charset=utf-8"
		cacheControl = "public, max-age=31536000, immutable"
	case "/style.css":
		data = assets.styleCSS
		contentType = "text/css; charset=utf-8"
		cacheControl = "no-store"
	case "/app.js":
		data = assets.appJS
		contentType = "application/javascript; charset=utf-8"
		cacheControl = "no-store"
	default:
		http.NotFound(w, r)
		return
	}
	if len(data) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func (s *Server) enforceAPIProtection(w http.ResponseWriter, r *http.Request) bool {
	authed, viaBearer := s.checkAuth(r)
	isPublicStatus := r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth/status"
	isPublicLogin := r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/login"
	// The executable is the published program. New machines download it before they have credentials.
	isPublicBinary := (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == "/api/v1/binary"

	if !isPublicStatus && !isPublicLogin && !isPublicBinary && !authed {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}

	if isMutatingMethod(r.Method) {
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			u, err := url.Parse(origin)
			validScheme := err == nil && (u.Scheme == "http" || u.Scheme == "https")
			if !validScheme || u.User != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
				writeAPIError(w, http.StatusForbidden, "cross-origin request rejected")
				return false
			}
		}
		if !viaBearer && r.Header.Get(csrfHeaderName) != csrfHeaderValue {
			writeAPIError(w, http.StatusForbidden, "missing required CSRF header")
			return false
		}
	}
	return true
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
		return true
	default:
		return false
	}
}

func (s *Server) checkAuth(r *http.Request) (authenticated bool, viaBearer bool) {
	if s.cfg.Token != "" {
		if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
			presented := strings.TrimPrefix(authz, "Bearer ")
			if subtle.ConstantTimeCompare([]byte(presented), []byte(s.cfg.Token)) == 1 {
				return true, true
			}
		}
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return false, false
	}
	now := s.now()
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	entry, ok := s.sessions[cookie.Value]
	if !ok {
		return false, false
	}
	if !now.Before(entry.expiresAt) {
		delete(s.sessions, cookie.Value)
		return false, false
	}
	return true, false
}

func (s *Server) verifyCredential(ctx context.Context, cred string) (bool, error) {
	if cred == "" {
		return false, nil
	}
	if s.cfg.Token != "" && subtle.ConstantTimeCompare([]byte(cred), []byte(s.cfg.Token)) == 1 {
		return true, nil
	}
	if s.cfg.PasswordHash != "" {
		if len([]byte(cred)) > maxBcryptPasswordLen {
			return false, nil
		}
		select {
		case s.bcryptSem <- struct{}{}:
			defer func() { <-s.bcryptSem }()
		case <-ctx.Done():
			return false, ctx.Err()
		}
		if bcrypt.CompareHashAndPassword([]byte(s.cfg.PasswordHash), []byte(cred)) == nil {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) createSession() (string, time.Time, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", time.Time{}, err
	}
	id := base64.RawURLEncoding.EncodeToString(buf)
	now := s.now()
	expiresAt := now.Add(s.sessionTTL)

	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	for k, v := range s.sessions {
		if !now.Before(v.expiresAt) {
			delete(s.sessions, k)
		}
	}
	for len(s.sessions) >= maxActiveSessions {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range s.sessions {
			if oldestKey == "" || v.createdAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.createdAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.sessions, oldestKey)
	}
	s.sessions[id] = sessionEntry{createdAt: now, expiresAt: expiresAt}
	return id, expiresAt, nil
}

func (s *Server) deleteSession(id string) {
	if id == "" {
		return
	}
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	delete(s.sessions, id)
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if i := strings.IndexByte(proto, ','); i >= 0 {
		proto = strings.TrimSpace(proto[:i])
	}
	return strings.EqualFold(proto, "https")
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		if r.RemoteAddr == "" {
			return "local"
		}
		return r.RemoteAddr
	}
	return host
}

// ─── Auth handlers ───────────────────────────────────────────────────────────

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	authed, _ := s.checkAuth(r)
	writeAPIJSON(w, http.StatusOK, AuthStatusResponse{
		Authenticated: authed,
		AuthModes:     AuthModes(s.cfg),
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	now := s.now()
	if !s.loginLimiter.reserveAttempt(ip, now) {
		w.Header().Set("Retry-After", "60")
		writeAPIError(w, http.StatusTooManyRequests, "too many failed login attempts, please try again later")
		return
	}
	var req struct {
		Credential string `json:"credential"`
	}
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &req) {
		return
	}
	ok, err := s.verifyCredential(r.Context(), req.Credential)
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "login cancelled")
		return
	}
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	s.loginLimiter.reset(ip)
	sessionID, expiresAt, err := s.createSession()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isHTTPS(r),
		Expires:  expiresAt,
		MaxAge:   int(s.sessionTTL.Seconds()),
	})
	writeAPIJSON(w, http.StatusOK, map[string]bool{"authenticated": true})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		s.deleteSession(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isHTTPS(r),
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
	writeAPIJSON(w, http.StatusOK, map[string]bool{"authenticated": false})
}

// ─── Overview & Nodes handlers ───────────────────────────────────────────────

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ov := s.backend.Overview()
	if ov.Groups == nil {
		ov.Groups = []string{}
	}
	if ov.Roles == nil {
		ov.Roles = []string{}
	}
	ov.Settings.WebUI.AuthModes = AuthModes(s.cfg)
	if ov.Settings.WebUI.Listen == "" {
		ov.Settings.WebUI.Listen = s.cfg.ListenValue()
	}
	if ov.Settings.WebUI.SessionTTL == "" {
		ov.Settings.WebUI.SessionTTL = s.sessionTTL.String()
	}
	writeAPIJSON(w, http.StatusOK, ov)
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	nodes := s.backend.Nodes()
	if nodes == nil {
		nodes = []NodeItem{}
	}
	writeAPIJSON(w, http.StatusOK, NodesResponse{Nodes: nodes})
}

func validateDiagnosticPeerName(raw string) (string, bool) {
	if strings.TrimSpace(raw) == "" || strings.ContainsAny(raw, `/\`) {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return raw, true
}

func (s *Server) handleNodeConnections(w http.ResponseWriter, r *http.Request) {
	name, ok := validateDiagnosticPeerName(r.PathValue("peername"))
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid peername")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	snapshot, err := s.backend.NodeConnections(ctx, name)
	switch {
	case err == nil:
		writeAPIJSON(w, http.StatusOK, snapshot)
	case errors.Is(err, ErrForbidden):
		writeAPIError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, context.DeadlineExceeded), ctx.Err() == context.DeadlineExceeded:
		writeAPIError(w, http.StatusGatewayTimeout, "查询连接超时，请检查节点是否可达")
	default:
		writeAPIError(w, http.StatusBadGateway, err.Error())
	}
}

func (s *Server) handleNodeConnectionPair(w http.ResponseWriter, r *http.Request) {
	observer, observerOK := validateDiagnosticPeerName(r.PathValue("peername"))
	query, err := url.ParseQuery(r.URL.RawQuery)
	target, targetOK := validateDiagnosticPeerName(query.Get("target"))
	if err != nil || !observerOK || !targetOK || observer == target || len(query) != 1 || len(query["target"]) != 1 {
		writeAPIError(w, http.StatusBadRequest, "请选择两个不同的节点")
		return
	}
	backend, ok := s.backend.(interface {
		NodeConnectionPair(context.Context, string, string) (NodeConnectionPairResponse, error)
	})
	if !ok {
		writeAPIError(w, http.StatusServiceUnavailable, "此版本无法查询双端连接")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 13*time.Second)
	defer cancel()
	pair, err := backend.NodeConnectionPair(ctx, observer, target)
	switch {
	case err == nil:
		writeAPIJSON(w, http.StatusOK, pair)
	case errors.Is(err, ErrForbidden):
		writeAPIError(w, http.StatusForbidden, "没有查看双端连接的权限")
	case errors.Is(err, ErrDisabled):
		writeAPIError(w, http.StatusServiceUnavailable, "双端诊断服务不可用")
	case errors.Is(err, context.DeadlineExceeded), ctx.Err() == context.DeadlineExceeded:
		writeAPIError(w, http.StatusGatewayTimeout, "查询连接超时，请检查节点是否可达")
	default:
		writeAPIError(w, http.StatusBadGateway, "无法读取双端连接")
	}
}

func (s *Server) pathBackendForNode(w http.ResponseWriter, r *http.Request) (pathActionBackend, string, bool) {
	name, ok := validateDiagnosticPeerName(r.PathValue("peername"))
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid peername")
		return nil, "", false
	}
	backend, ok := s.backend.(pathActionBackend)
	if !ok {
		writePathAPIError(w, ErrDisabled)
		return nil, "", false
	}
	return backend, name, true
}

func (s *Server) handlePathStatus(w http.ResponseWriter, r *http.Request) {
	backend, name, ok := s.pathBackendForNode(w, r)
	if !ok {
		return
	}
	status, err := backend.PathStatus(r.Context(), name)
	if err != nil {
		writePathAPIError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, status)
}

func (s *Server) handlePathAction(w http.ResponseWriter, r *http.Request) {
	backend, name, ok := s.pathBackendForNode(w, r)
	if !ok {
		return
	}
	if r.URL.RawQuery != "" {
		writeAPIError(w, http.StatusBadRequest, "unexpected query parameters")
		return
	}
	action, ok := decodePathAction(w, r)
	if !ok {
		return
	}
	task, err := backend.PathAction(r.Context(), name, action)
	if err != nil {
		writePathAPIError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusAccepted, task)
}

func (s *Server) handlePathHistory(w http.ResponseWriter, r *http.Request) {
	backend, name, ok := s.pathBackendForNode(w, r)
	if !ok {
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	taskID := query.Get("task_id")
	if err != nil || (len(query) != 0 && (len(query) != 1 || len(query["task_id"]) != 1 || !validPathToken(taskID, 64))) {
		writeAPIError(w, http.StatusBadRequest, "invalid task_id")
		return
	}
	tasks, err := backend.PathHistory(r.Context(), name, taskID)
	if err != nil {
		writePathAPIError(w, err)
		return
	}
	if tasks == nil {
		tasks = []PathTask{}
	}
	writeAPIJSON(w, http.StatusOK, tasks)
}

var pathTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func validPathToken(value string, max int) bool {
	return len(value) <= max && pathTokenPattern.MatchString(value)
}

func decodePathAction(w http.ResponseWriter, r *http.Request) (PathActionRequest, bool) {
	var action PathActionRequest
	body := http.MaxBytesReader(w, r.Body, maxPathActionBytes)
	payload, err := io.ReadAll(body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeAPIError(w, http.StatusBadRequest, "could not read request body")
		}
		return action, false
	}
	if !parsePathAction(payload, &action) {
		writeAPIError(w, http.StatusBadRequest, "expected action, ref and request_id")
		return action, false
	}
	return action, true
}

func parsePathAction(payload []byte, action *PathActionRequest) bool {
	dec := json.NewDecoder(bytes.NewReader(payload))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	fields := map[string]*string{"action": &action.Action, "ref": &action.Ref, "request_id": &action.RequestID}
	for dec.More() {
		tok, err := dec.Token()
		key, _ := tok.(string)
		dst, exists := fields[key]
		if err != nil || !exists || dec.Decode(dst) != nil {
			return false
		}
		delete(fields, key)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || len(fields) != 0 {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	switch action.Action {
	case "probe", "optimize", "restore", "resume_auto":
		return validPathToken(action.Ref, 256) && validPathToken(action.RequestID, 64)
	default:
		return false
	}
}

func writePathAPIError(w http.ResponseWriter, err error) {
	status, code, message := http.StatusInternalServerError, "failed", "无法完成本机路径操作"
	switch {
	case errors.Is(err, ErrPathBusy):
		status, code, message = http.StatusConflict, "busy", "已有路径操作正在运行或排空"
	case errors.Is(err, ErrPathRateLimited):
		status, code, message = http.StatusTooManyRequests, "rate_limited", "已达到路径操作频率上限"
	case errors.Is(err, ErrDisabled):
		status, code, message = http.StatusServiceUnavailable, "disabled", "本机路径操作未开启或当前版本不支持"
	case errors.Is(err, ErrForbidden):
		status, code, message = http.StatusForbidden, "denied", "当前节点没有执行此操作的权限"
	case errors.Is(err, ErrConflict):
		status, code, message = http.StatusConflict, "conflict", "操作引用已失效，请刷新后重试"
	case errors.Is(err, ErrNotFound):
		status, code, message = http.StatusNotFound, "not_found", "找不到本机对该节点的路径记录"
	case errors.Is(err, ErrInvalidName):
		status, code, message = http.StatusBadRequest, "invalid", "无效的路径操作"
	case errors.Is(err, context.DeadlineExceeded):
		status, code, message = http.StatusGatewayTimeout, "timeout", "读取本机路径状态超时"
	}
	writeAPIJSON(w, status, map[string]string{"error": message, "code": code})
}

func (s *Server) handlePingNode(w http.ResponseWriter, r *http.Request) {
	peerName, ok := validateDiagnosticPeerName(r.PathValue("peername"))
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid peername")
		return
	}
	pingCtx, cancel := context.WithTimeout(r.Context(), pingTimeout)
	defer cancel()
	rtt, err := s.backend.PingNode(pingCtx, peerName)
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeAPIJSON(w, http.StatusOK, PingResponse{
		PeerName: peerName,
		RTTMs:    float64(rtt.Microseconds()) / 1000.0,
	})
}

func (s *Server) handleRenameNodePeer(w http.ResponseWriter, r *http.Request) {
	peerName, err := ValidatePeerPathName(r.PathValue("peername"))
	if err != nil {
		writeBackendError(w, err)
		return
	}
	var req struct {
		PeerName string `json:"peername"`
	}
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &req) {
		return
	}
	newName, err := ValidatePeerPathName(req.PeerName)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	rec, err := s.backend.RenameNodePeer(peerName, newName)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, rec)
}

func (s *Server) handleUpdateNodeGroups(w http.ResponseWriter, r *http.Request) {
	peerName, err := ValidatePeerPathName(r.PathValue("peername"))
	if err != nil {
		writeBackendError(w, err)
		return
	}
	var req struct {
		Groups []string `json:"groups"`
	}
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &req) {
		return
	}
	rec, err := s.backend.UpdateNodeGroups(peerName, req.Groups)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, rec)
}

func (s *Server) handleSetNodeDisplayName(w http.ResponseWriter, r *http.Request) {
	peerName, err := ValidatePeerPathName(r.PathValue("peername"))
	if err != nil {
		writeBackendError(w, err)
		return
	}
	var req struct {
		DisplayName string `json:"display_name"`
	}
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &req) {
		return
	}
	saved, err := s.backend.SetNodeDisplayName(peerName, req.DisplayName)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, NodeDisplayNameResponse{
		PeerName:    peerName,
		DisplayName: saved,
	})
}

// ─── Enroll handlers ─────────────────────────────────────────────────────────

func (s *Server) handleEnrollState(w http.ResponseWriter, r *http.Request) {
	st := s.backend.EnrollState()
	if st.Enabled {
		if st.Pending == nil {
			st.Pending = []enroll.PendingView{}
		}
		if st.AuthKeys == nil {
			st.AuthKeys = []enroll.AuthKey{}
		}
		if st.Revoked == nil {
			st.Revoked = []enroll.RevokedEntry{}
		}
		if st.DefaultGroups == nil {
			st.DefaultGroups = []string{}
		}
	}
	writeAPIJSON(w, http.StatusOK, st)
}

func (s *Server) handleEnrollApprove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Ref    string   `json:"ref"`
		Groups []string `json:"groups"`
		Force  bool     `json:"force"`
	}
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &req) {
		return
	}
	if strings.TrimSpace(req.Ref) == "" {
		writeAPIError(w, http.StatusBadRequest, "ref is required")
		return
	}
	rec, err := s.backend.ApproveEnroll(req.Ref, req.Groups, req.Force)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, rec)
}

func (s *Server) handleEnrollReject(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Ref    string `json:"ref"`
		Reason string `json:"reason"`
	}
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &req) {
		return
	}
	if strings.TrimSpace(req.Ref) == "" {
		writeAPIError(w, http.StatusBadRequest, "ref is required")
		return
	}
	if err := s.backend.RejectEnroll(req.Ref, req.Reason); err != nil {
		writeBackendError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]string{"status": "rejected"})
}

func (s *Server) handleEnrollRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PeerName string `json:"peername"`
	}
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &req) {
		return
	}
	if strings.TrimSpace(req.PeerName) == "" {
		writeAPIError(w, http.StatusBadRequest, "peername is required")
		return
	}
	rec, err := s.backend.RevokeNode(req.PeerName)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, rec)
}

func (s *Server) handleEnrollCreateAuthKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Groups      []string `json:"groups"`
		Reusable    bool     `json:"reusable"`
		TTL         string   `json:"ttl"`
		Description string   `json:"description"`
	}
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &req) {
		return
	}
	ttlStr := strings.TrimSpace(req.TTL)
	if ttlStr == "" {
		ttlStr = "24h"
	}
	ttl, err := time.ParseDuration(ttlStr)
	if err != nil || ttl <= 0 {
		writeAPIError(w, http.StatusBadRequest, "ttl must be a positive duration")
		return
	}
	resp, err := s.backend.CreateAuthKey(req.Groups, req.Reusable, ttl, req.Description)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, resp)
}

func (s *Server) handleEnrollDeleteAuthKey(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || strings.ContainsAny(id, `/\`) {
		writeAPIError(w, http.StatusBadRequest, "invalid authkey id")
		return
	}
	if err := s.backend.DeleteAuthKey(id); err != nil {
		writeBackendError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ─── Configs handlers ────────────────────────────────────────────────────────

func (s *Server) handleConfigsList(w http.ResponseWriter, r *http.Request) {
	resp, err := s.backend.ListConfigs()
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if resp.Nodes == nil {
		resp.Nodes = []ConfigListItem{}
	}
	if resp.Groups == nil {
		resp.Groups = []ConfigListItem{}
	}
	writeAPIJSON(w, http.StatusOK, resp)
}

func (s *Server) handleConfigsValidate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Scope   string `json:"scope"`
		Content string `json:"content"`
	}
	if !decodeJSONBody(w, r, maxYAMLBodyBytes, &req) {
		return
	}
	var err error
	if strings.TrimSpace(req.Scope) == "acl" {
		err = config.ValidateACLFile([]byte(req.Content))
	} else {
		err = config.ValidateSupplement([]byte(req.Content))
	}
	if err != nil {
		writeAPIJSON(w, http.StatusOK, ConfigValidateResponse{Valid: false, Error: err.Error()})
		return
	}
	writeAPIJSON(w, http.StatusOK, ConfigValidateResponse{Valid: true})
}

func (s *Server) handleConfigsRead(w http.ResponseWriter, r *http.Request) {
	scope := r.PathValue("scope")
	name := r.PathValue("name")
	if err := validateScopeAndName(scope, name, true); err != nil {
		writeBackendError(w, err)
		return
	}
	resp, err := s.backend.ReadConfig(scope, name)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, resp)
}

func (s *Server) handleConfigsWrite(w http.ResponseWriter, r *http.Request) {
	scope := r.PathValue("scope")
	name := r.PathValue("name")
	if err := validateScopeAndName(scope, name, false); err != nil {
		writeBackendError(w, err)
		return
	}
	var req struct {
		Content string `json:"content"`
	}
	if !decodeJSONBody(w, r, maxYAMLBodyBytes, &req) {
		return
	}
	var validateErr error
	if scope == "acl" {
		validateErr = config.ValidateACLFile([]byte(req.Content))
	} else {
		validateErr = config.ValidateSupplement([]byte(req.Content))
	}
	if validateErr != nil {
		writeAPIError(w, http.StatusBadRequest, validateErr.Error())
		return
	}
	resp, err := s.backend.WriteConfig(r.Context(), scope, name, req.Content)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, resp)
}

func (s *Server) handleConfigsDelete(w http.ResponseWriter, r *http.Request) {
	scope := r.PathValue("scope")
	name := r.PathValue("name")
	if err := validateScopeAndName(scope, name, false); err != nil {
		writeBackendError(w, err)
		return
	}
	if err := s.backend.DeleteConfig(r.Context(), scope, name); err != nil {
		writeBackendError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleConfigsApplyGroup(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !ValidateConfigName(name) {
		writeAPIError(w, http.StatusBadRequest, ErrInvalidName.Error())
		return
	}
	var req struct {
		DryRun bool `json:"dry_run"`
	}
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &req) {
		return
	}
	resp, err := s.backend.ApplyGroupConfig(r.Context(), name, req.DryRun)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if resp.Targets == nil {
		resp.Targets = []string{}
	}
	if resp.Applied == nil {
		resp.Applied = []string{}
	}
	writeAPIJSON(w, http.StatusOK, resp)
}

func validateScopeAndName(scope, name string, allowControl bool) error {
	switch scope {
	case "node", "group":
		if !ValidateConfigName(name) {
			return fmt.Errorf("%w: must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ without '..' or trailing '.'", ErrInvalidName)
		}
		return nil
	case "acl":
		if name != aclFileName {
			return fmt.Errorf("%w: acl config name must be %s", ErrInvalidName, aclFileName)
		}
		return nil
	case "control":
		if !allowControl {
			return ErrReadOnly
		}
		if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
			return ErrInvalidName
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown scope %q", ErrInvalidName, scope)
	}
}

// ─── JSON helpers ────────────────────────────────────────────────────────────

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	body := http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(body)
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeAPIError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func writeAPIJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeAPIJSON(w, status, map[string]string{"error": msg})
}

func writeBackendError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrDisabled):
		writeAPIError(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, ErrReadOnly):
		writeAPIError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrNotFound), errors.Is(err, enroll.ErrNotFound), errors.Is(err, os.ErrNotExist):
		writeAPIError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrConflict), errors.Is(err, enroll.ErrConflict):
		writeAPIError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrInvalidName), errors.Is(err, ErrSymlink), errors.Is(err, enroll.ErrInvalid):
		writeAPIError(w, http.StatusBadRequest, err.Error())
	default:
		writeAPIError(w, http.StatusBadRequest, err.Error())
	}
}

// ─── Safe Config Store & Secret Redaction ────────────────────────────────────

// ConfigStore manages safe reads/writes/deletes under config_dir and read-only
// redacted reads of the control node configuration file.
type ConfigStore struct {
	ConfigDir         string
	ControlConfigPath string
	HasConfigAdmin    bool
	NodeYAMLLock      func() (unlock func())
	OnNodeChanged     func(ctx context.Context, peerName string) error
	OnACLChanged      func(ctx context.Context) error
}

// openConfigRoot opens cs.ConfigDir as an os.Root while rejecting symlinks on
// cs.ConfigDir itself. When createIfMissing is true, missing ConfigDir is
// created with 0700 permissions first.
func (cs *ConfigStore) openConfigRoot(createIfMissing bool) (*os.Root, string, error) {
	if cs == nil || strings.TrimSpace(cs.ConfigDir) == "" {
		return nil, "", fmt.Errorf("%w: p2p.config_dir is not configured", ErrDisabled)
	}
	baseAbs, err := filepath.Abs(cs.ConfigDir)
	if err != nil {
		return nil, "", err
	}
	info, err := os.Lstat(baseAbs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && createIfMissing {
			if mkErr := os.MkdirAll(baseAbs, 0o700); mkErr != nil {
				return nil, "", mkErr
			}
			info, err = os.Lstat(baseAbs)
		}
		if err != nil {
			return nil, "", err
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("%w: config_dir", ErrSymlink)
	}
	if !info.IsDir() {
		return nil, "", fmt.Errorf("%w: config_dir is not a directory", ErrInvalidName)
	}
	root, err := os.OpenRoot(baseAbs)
	if err != nil {
		return nil, "", err
	}
	return root, baseAbs, nil
}

func relConfigPath(scope, name string) (string, error) {
	if !ValidateConfigName(name) {
		return "", ErrInvalidName
	}
	switch scope {
	case "node":
		return name + ".yml", nil
	case "group":
		return groupTemplateDirName + "/" + name + ".yml", nil
	default:
		return "", ErrInvalidName
	}
}

func checkGroupDirNoSymlink(root *os.Root) error {
	info, err := root.Lstat(groupTemplateDirName)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrSymlink, groupTemplateDirName)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrInvalidName, groupTemplateDirName)
	}
	return nil
}

func readFileCapped(f *os.File, maxBytes int64) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", ErrInvalidName)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("config file exceeds maximum size of %d bytes", maxBytes)
	}
	return data, nil
}

// HasNodeConfig reports whether <ConfigDir>/<peerName>.yml exists as a regular
// non-symlink file inside a non-symlink ConfigDir.
func (cs *ConfigStore) HasNodeConfig(peerName string) bool {
	rel, err := relConfigPath("node", peerName)
	if err != nil {
		return false
	}
	root, _, err := cs.openConfigRoot(false)
	if err != nil {
		return false
	}
	defer root.Close()
	info, err := root.Lstat(rel)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular()
}

// List enumerates node and group YAML files in ConfigDir.
func (cs *ConfigStore) List() (ConfigListResponse, error) {
	resp := ConfigListResponse{
		HasConfigDir:   strings.TrimSpace(cs.ConfigDir) != "",
		HasConfigAdmin: cs.HasConfigAdmin,
		Nodes:          []ConfigListItem{},
		Groups:         []ConfigListItem{},
		HasControl:     strings.TrimSpace(cs.ControlConfigPath) != "",
	}
	if resp.HasControl {
		resp.ControlName = filepath.Base(cs.ControlConfigPath)
	}
	if !resp.HasConfigDir {
		return resp, nil
	}
	root, _, err := cs.openConfigRoot(false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return resp, nil
		}
		return ConfigListResponse{}, err
	}
	defer root.Close()

	nodes, err := listYAMLDirInRoot(root, ".", "")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ConfigListResponse{}, err
	}
	resp.Nodes = nodes
	if aclInfo, err := root.Lstat(aclFileName); err == nil && aclInfo.Mode().IsRegular() {
		resp.HasACL = true
	}

	if err := checkGroupDirNoSymlink(root); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return ConfigListResponse{}, err
		}
	} else {
		groups, err := listYAMLDirInRoot(root, groupTemplateDirName, groupTemplateDirName+"/")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return ConfigListResponse{}, err
		}
		resp.Groups = groups
	}
	return resp, nil
}

func listYAMLDirInRoot(root *os.Root, dirRel, labelPrefix string) ([]ConfigListItem, error) {
	f, err := root.Open(dirRel)
	if err != nil {
		return []ConfigListItem{}, err
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
	if err != nil {
		return []ConfigListItem{}, err
	}
	out := make([]ConfigListItem, 0, len(entries))
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 || entry.IsDir() {
			continue
		}
		fname := entry.Name()
		if !strings.HasSuffix(fname, ".yml") {
			continue
		}
		base := strings.TrimSuffix(fname, ".yml")
		if !ValidateConfigName(base) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, ConfigListItem{
			Name:    base,
			Label:   labelPrefix + fname,
			Size:    info.Size(),
			ModTime: info.ModTime(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ReadACL safely reads <ConfigDir>/_acl.yml while rejecting symlinks.
func (cs *ConfigStore) ReadACL() (ConfigFileResponse, error) {
	root, _, err := cs.openConfigRoot(false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ConfigFileResponse{}, fmt.Errorf("%w: %s", ErrNotFound, aclFileName)
		}
		return ConfigFileResponse{}, err
	}
	defer root.Close()

	info, err := root.Lstat(aclFileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ConfigFileResponse{}, fmt.Errorf("%w: %s", ErrNotFound, aclFileName)
		}
		return ConfigFileResponse{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ConfigFileResponse{}, ErrSymlink
	}
	if !info.Mode().IsRegular() {
		return ConfigFileResponse{}, fmt.Errorf("%w: not a regular file", ErrInvalidName)
	}
	f, err := root.Open(aclFileName)
	if err != nil {
		return ConfigFileResponse{}, err
	}
	defer f.Close()
	data, err := readFileCapped(f, maxYAMLBodyBytes)
	if err != nil {
		return ConfigFileResponse{}, err
	}
	return ConfigFileResponse{
		Scope:     "acl",
		Name:      aclFileName,
		PathLabel: aclFileName,
		ReadOnly:  false,
		Content:   string(data),
	}, nil
}

// WriteACL validates and atomically writes <ConfigDir>/_acl.yml.
func (cs *ConfigStore) WriteACL(ctx context.Context, content string) (ConfigWriteResponse, error) {
	if err := config.ValidateACLFile([]byte(content)); err != nil {
		return ConfigWriteResponse{}, err
	}
	root, baseAbs, err := cs.openConfigRoot(true)
	if err != nil {
		return ConfigWriteResponse{}, err
	}
	defer root.Close()

	if info, err := root.Lstat(aclFileName); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return ConfigWriteResponse{}, ErrSymlink
		}
		if info.IsDir() {
			return ConfigWriteResponse{}, fmt.Errorf("%w: target is a directory", ErrInvalidName)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ConfigWriteResponse{}, err
	}

	target := filepath.Join(baseAbs, aclFileName)
	if err := enroll.WriteFileAtomic(target, []byte(content), 0o600); err != nil {
		return ConfigWriteResponse{}, err
	}
	resp := ConfigWriteResponse{Saved: true}
	if cs.HasConfigAdmin && cs.OnACLChanged != nil {
		if err := cs.OnACLChanged(ctx); err != nil {
			resp.PushError = err.Error()
		} else {
			resp.Pushed = true
		}
	}
	return resp, nil
}

// DeleteACL safely removes <ConfigDir>/_acl.yml.
func (cs *ConfigStore) DeleteACL(ctx context.Context) error {
	root, _, err := cs.openConfigRoot(false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrNotFound, aclFileName)
		}
		return err
	}
	defer root.Close()

	info, err := root.Lstat(aclFileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrNotFound, aclFileName)
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: not a regular file", ErrInvalidName)
	}
	if err := root.Remove(aclFileName); err != nil {
		return err
	}
	if cs.HasConfigAdmin && cs.OnACLChanged != nil {
		_ = cs.OnACLChanged(ctx)
	}
	return nil
}

// Read returns the content of a node, group, acl, or redacted control config file.
func (cs *ConfigStore) Read(scope, name string) (ConfigFileResponse, error) {
	if scope == "acl" {
		if name != aclFileName {
			return ConfigFileResponse{}, ErrInvalidName
		}
		return cs.ReadACL()
	}
	if scope == "control" {
		if strings.TrimSpace(cs.ControlConfigPath) == "" {
			return ConfigFileResponse{}, ErrNotFound
		}
		f, err := os.Open(cs.ControlConfigPath)
		if err != nil {
			return ConfigFileResponse{}, err
		}
		defer f.Close()
		data, err := readFileCapped(f, maxYAMLBodyBytes)
		if err != nil {
			return ConfigFileResponse{}, err
		}
		redacted, err := RedactControlConfig(data)
		if err != nil {
			return ConfigFileResponse{}, fmt.Errorf("redact control config: %w", err)
		}
		base := filepath.Base(cs.ControlConfigPath)
		return ConfigFileResponse{
			Scope:     "control",
			Name:      base,
			PathLabel: base + " (只读)",
			ReadOnly:  true,
			Content:   string(redacted),
		}, nil
	}

	rel, err := relConfigPath(scope, name)
	if err != nil {
		return ConfigFileResponse{}, err
	}
	root, _, err := cs.openConfigRoot(false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ConfigFileResponse{}, fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		return ConfigFileResponse{}, err
	}
	defer root.Close()

	if scope == "group" {
		if err := checkGroupDirNoSymlink(root); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return ConfigFileResponse{}, fmt.Errorf("%w: %s", ErrNotFound, name)
			}
			return ConfigFileResponse{}, err
		}
	}
	info, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ConfigFileResponse{}, fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		return ConfigFileResponse{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ConfigFileResponse{}, ErrSymlink
	}
	if !info.Mode().IsRegular() {
		return ConfigFileResponse{}, fmt.Errorf("%w: not a regular file", ErrInvalidName)
	}
	f, err := root.Open(rel)
	if err != nil {
		return ConfigFileResponse{}, err
	}
	defer f.Close()
	data, err := readFileCapped(f, maxYAMLBodyBytes)
	if err != nil {
		return ConfigFileResponse{}, err
	}
	label := name + ".yml"
	if scope == "group" {
		label = groupTemplateDirName + "/" + label
	}
	return ConfigFileResponse{
		Scope:     scope,
		Name:      name,
		PathLabel: label,
		ReadOnly:  false,
		Content:   string(data),
	}, nil
}

// Write validates and atomically writes a node, group, or acl YAML file.
func (cs *ConfigStore) Write(ctx context.Context, scope, name, content string) (ConfigWriteResponse, error) {
	if scope == "control" {
		return ConfigWriteResponse{}, ErrReadOnly
	}
	if scope == "acl" {
		if name != aclFileName {
			return ConfigWriteResponse{}, ErrInvalidName
		}
		return cs.WriteACL(ctx, content)
	}
	if err := config.ValidateSupplement([]byte(content)); err != nil {
		return ConfigWriteResponse{}, err
	}
	rel, err := relConfigPath(scope, name)
	if err != nil {
		return ConfigWriteResponse{}, err
	}
	holdNodeLock := scope == "node" && cs.NodeYAMLLock != nil
	var unlock func()
	if holdNodeLock {
		unlock = cs.NodeYAMLLock()
		defer unlock()
	}
	root, baseAbs, err := cs.openConfigRoot(true)
	if err != nil {
		return ConfigWriteResponse{}, err
	}
	defer root.Close()

	if scope == "group" {
		if err := checkGroupDirNoSymlink(root); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if mkErr := root.Mkdir(groupTemplateDirName, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
					return ConfigWriteResponse{}, mkErr
				}
				if err := checkGroupDirNoSymlink(root); err != nil {
					return ConfigWriteResponse{}, err
				}
			} else {
				return ConfigWriteResponse{}, err
			}
		}
	}
	if info, err := root.Lstat(rel); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return ConfigWriteResponse{}, ErrSymlink
		}
		if info.IsDir() {
			return ConfigWriteResponse{}, fmt.Errorf("%w: target is a directory", ErrInvalidName)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ConfigWriteResponse{}, err
	}

	target := filepath.Join(baseAbs, filepath.FromSlash(rel))
	if err := enroll.WriteFileAtomic(target, []byte(content), 0o600); err != nil {
		return ConfigWriteResponse{}, err
	}
	resp := ConfigWriteResponse{Saved: true}
	if scope == "node" && cs.HasConfigAdmin && cs.OnNodeChanged != nil {
		if err := cs.OnNodeChanged(ctx, name); err != nil {
			resp.PushError = err.Error()
		} else {
			resp.Pushed = true
		}
	}
	return resp, nil
}

// Delete safely removes a node, group, or acl YAML file.
func (cs *ConfigStore) Delete(ctx context.Context, scope, name string) error {
	if scope == "control" {
		return ErrReadOnly
	}
	if scope == "acl" {
		if name != aclFileName {
			return ErrInvalidName
		}
		return cs.DeleteACL(ctx)
	}
	rel, err := relConfigPath(scope, name)
	if err != nil {
		return err
	}
	root, _, err := cs.openConfigRoot(false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		return err
	}
	defer root.Close()

	if scope == "group" {
		if err := checkGroupDirNoSymlink(root); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%w: %s", ErrNotFound, name)
			}
			return err
		}
	}
	info, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: not a regular file", ErrInvalidName)
	}
	removeFn := func() error { return root.Remove(rel) }
	if scope == "node" && cs.NodeYAMLLock != nil {
		unlock := cs.NodeYAMLLock()
		err := removeFn()
		unlock()
		if err != nil {
			return err
		}
	} else if err := removeFn(); err != nil {
		return err
	}
	if scope == "node" && cs.HasConfigAdmin && cs.OnNodeChanged != nil {
		_ = cs.OnNodeChanged(ctx, name)
	}
	return nil
}

// ApplyGroup writes a group template to each target peername and triggers push.
func (cs *ConfigStore) ApplyGroup(ctx context.Context, groupName string, targets []string, dryRun bool) (ApplyGroupResponse, error) {
	if !ValidateConfigName(groupName) {
		return ApplyGroupResponse{}, ErrInvalidName
	}
	tpl, err := cs.Read("group", groupName)
	if err != nil {
		return ApplyGroupResponse{}, err
	}
	if err := config.ValidateSupplement([]byte(tpl.Content)); err != nil {
		return ApplyGroupResponse{}, fmt.Errorf("invalid group template: %w", err)
	}
	cleanTargets := make([]string, 0, len(targets))
	seen := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		if !ValidateConfigName(t) {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		cleanTargets = append(cleanTargets, t)
	}
	sort.Strings(cleanTargets)

	resp := ApplyGroupResponse{
		Group:   groupName,
		DryRun:  dryRun,
		Targets: cleanTargets,
		Applied: []string{},
	}
	if dryRun {
		return resp, nil
	}
	errs := make(map[string]string)
	for _, target := range cleanTargets {
		wResp, err := cs.Write(ctx, "node", target, tpl.Content)
		if err != nil {
			errs[target] = err.Error()
			continue
		}
		if wResp.PushError != "" {
			errs[target] = wResp.PushError
		}
		resp.Applied = append(resp.Applied, target)
	}
	if len(errs) > 0 {
		resp.Errors = errs
	}
	return resp, nil
}

// RedactControlConfig parses a pnet YAML config via yaml.Node AST (preserving
// structure and comments), follows YAML anchors/aliases/merge keys safely, and
// replaces sensitive secrets and proxy URL credentials with redacted values.
func RedactControlConfig(data []byte) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return data, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return data, nil
	}
	root := resolveAlias(doc.Content[0], nil)
	if root == nil || root.Kind != yaml.MappingNode {
		return data, nil
	}

	for _, webUI := range mappingValues(root, "web_ui", nil) {
		redactMappingKey(webUI, "token")
		redactMappingKey(webUI, "password_hash")
	}
	for _, p2p := range mappingValues(root, "p2p", nil) {
		redactMappingKey(p2p, "obfs_key")
	}
	for _, httpTun := range mappingValues(root, "httptun", nil) {
		for _, srv := range mappingValues(httpTun, "server", nil) {
			redactMappingKey(srv, "auth_token")
		}
		for _, clients := range mappingValues(httpTun, "clients", nil) {
			for _, item := range sequenceItems(clients) {
				redactMappingKey(item, "auth_token")
				scrubProxyUserinfoKey(item, "socks5_proxy")
			}
		}
	}
	for _, ftun := range mappingValues(root, "ftun", nil) {
		for _, item := range sequenceItems(ftun) {
			scrubProxyUserinfoKey(item, "socks5_proxy")
		}
	}
	for _, httpProxy := range mappingValues(root, "http_proxy", nil) {
		scrubProxyUserinfoKey(httpProxy, "socks5_proxy")
	}
	for _, socks := range mappingValues(root, "socks5", nil) {
		for _, password := range mappingValues(socks, "password", nil) {
			redactSecretNode(password, false)
		}
		for _, password := range mappingValues(socks, "upstream_password", nil) {
			redactSecretNode(password, false)
		}
	}
	for _, sshSvc := range mappingValues(root, "ssh_service", nil) {
		for _, users := range mappingValues(sshSvc, "users", nil) {
			for _, item := range sequenceItems(users) {
				redactMappingKey(item, "password")
			}
		}
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func resolveAlias(n *yaml.Node, visited map[*yaml.Node]bool) *yaml.Node {
	if n == nil {
		return nil
	}
	if visited == nil {
		visited = make(map[*yaml.Node]bool)
	}
	for n != nil && n.Kind == yaml.AliasNode {
		if visited[n] {
			return nil
		}
		visited[n] = true
		n = n.Alias
	}
	return n
}

func sequenceItems(n *yaml.Node) []*yaml.Node {
	seq := resolveAlias(n, nil)
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return nil
	}
	return seq.Content
}

// mappingValues returns every value node matching key in mapping m, including
// entries inherited via YAML merge keys (<<) and aliases, guarded against cycles.
func mappingValues(m *yaml.Node, key string, visited map[*yaml.Node]bool) []*yaml.Node {
	if visited == nil {
		visited = make(map[*yaml.Node]bool)
	}
	target := resolveAlias(m, nil)
	if target == nil || target.Kind != yaml.MappingNode || visited[target] {
		return nil
	}
	visited[target] = true

	var out []*yaml.Node
	for i := 0; i+1 < len(target.Content); i += 2 {
		kNode := target.Content[i]
		vNode := target.Content[i+1]
		if kNode.Value == key {
			out = append(out, vNode)
		} else if kNode.Value == "<<" || kNode.Tag == "!!merge" {
			merged := resolveAlias(vNode, nil)
			if merged == nil {
				continue
			}
			switch merged.Kind {
			case yaml.MappingNode:
				out = append(out, mappingValues(merged, key, visited)...)
			case yaml.SequenceNode:
				for _, item := range merged.Content {
					out = append(out, mappingValues(item, key, visited)...)
				}
			}
		}
	}
	return out
}

func redactMappingKey(m *yaml.Node, key string) {
	for _, v := range mappingValues(m, key, nil) {
		redactSecretNode(v, true)
	}
}

func redactSecretNode(v *yaml.Node, trimSpace bool) {
	target := resolveAlias(v, nil)
	if target == nil {
		return
	}
	if target.Kind == yaml.ScalarNode {
		value := target.Value
		if trimSpace {
			value = strings.TrimSpace(value)
		}
		if value == "" {
			return
		}
	}
	target.Kind = yaml.ScalarNode
	target.Tag = "!!str"
	target.Style = 0
	target.Value = redactedPlaceholder
	target.Content = nil
}

func scrubProxyUserinfoKey(m *yaml.Node, key string) {
	for _, v := range mappingValues(m, key, nil) {
		target := resolveAlias(v, nil)
		if target == nil || target.Kind != yaml.ScalarNode {
			continue
		}
		scrubbed, changed := scrubURLUserinfo(target.Value)
		if changed {
			target.Value = scrubbed
			target.Style = 0
		}
	}
}

func scrubURLUserinfo(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return raw, false
	}
	if u, err := url.Parse(s); err == nil && u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword("REDACTED", "REDACTED")
		} else {
			u.User = url.User("REDACTED")
		}
		return u.String(), true
	}
	// Defensive fallback for malformed URLs that still carry scheme://user:pass@host.
	if schemeIdx := strings.Index(s, "://"); schemeIdx >= 0 {
		rest := s[schemeIdx+3:]
		if atIdx := strings.LastIndex(rest, "@"); atIdx >= 0 {
			return s[:schemeIdx+3] + "REDACTED:REDACTED@" + rest[atIdx+1:], true
		}
	}
	return raw, false
}
