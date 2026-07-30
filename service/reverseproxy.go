package service

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"pnet/config"

	log "github.com/sirupsen/logrus"
)

var (
	reverseVarPatternBrace = regexp.MustCompile(`\$\{([a-zA-Z0-9_]+)\}`)
	reverseVarPatternPlain = regexp.MustCompile(`\$([a-zA-Z0-9_]+)`)
)

type compiledReverseRoute struct {
	hostPattern string
	hostRegex   *regexp.Regexp
	pathRegex   *regexp.Regexp
	cfg         config.ReverseRouteConfig
	logger      *log.Logger
	logFile     *os.File
	tlsBackend  bool
	tlsConfig   *tls.Config
}

type reverseProxyService struct {
	ln      net.Listener
	cancel  context.CancelFunc
	runtime *nodeRuntime

	srv    *http.Server
	routes []*compiledReverseRoute

	mu        sync.Mutex
	rrCounter map[string]int
}

func startReverseProxy(ctx context.Context, cfg config.ReverseProxyConfig, runtime *nodeRuntime) (*reverseProxyService, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	listen := strings.TrimSpace(cfg.Listen)
	if listen == "" {
		listen = "127.0.0.1:18080"
	}
	ln, err := NetListen(listen)
	if err != nil {
		return nil, fmt.Errorf("reverse proxy listen %s: %w", listen, err)
	}

	routes, err := compileReverseRoutes(cfg)
	if err != nil {
		ln.Close()
		return nil, err
	}

	svcCtx, cancel := context.WithCancel(ctx)
	svc := &reverseProxyService{
		ln:        ln,
		cancel:    cancel,
		runtime:   runtime,
		routes:    routes,
		rrCounter: make(map[string]int),
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	svc.srv = &http.Server{
		Handler:        http.HandlerFunc(svc.proxyHandler),
		MaxHeaderBytes: 1 << 20,
		Protocols:      protocols,
	}

	go func() {
		if serveErr := svc.srv.Serve(ln); serveErr != nil && serveErr != http.ErrServerClosed && !errors.Is(serveErr, net.ErrClosed) {
			log.WithError(serveErr).Warn("reverse proxy serve failed")
		}
	}()

	go func() {
		<-svcCtx.Done()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = svc.srv.Shutdown(shutdownCtx)
	}()

	log.WithFields(log.Fields{"listen": listen, "routes": len(routes)}).Info("pnet reverse proxy started")
	return svc, nil
}

func compileReverseRoutes(cfg config.ReverseProxyConfig) ([]*compiledReverseRoute, error) {
	routes := make([]*compiledReverseRoute, 0)
	for host, hostRoutes := range cfg.Routes {
		pattern := strings.TrimSpace(host)
		if pattern == "" {
			pattern = "*"
		}

		var hostRegex *regexp.Regexp
		if strings.HasPrefix(pattern, "~") {
			r, err := regexp.Compile(strings.TrimPrefix(pattern, "~"))
			if err != nil {
				closeReverseRouteLogs(routes)
				return nil, fmt.Errorf("reverse proxy compile host regex %s: %w", pattern, err)
			}
			hostRegex = r
		}

		for _, routeCfg := range hostRoutes {
			pathRegex, err := regexp.Compile(routeCfg.Path)
			if err != nil {
				closeReverseRouteLogs(routes)
				return nil, fmt.Errorf("reverse proxy compile path regex %s: %w", routeCfg.Path, err)
			}
			if len(routeCfg.Backends) == 0 {
				closeReverseRouteLogs(routes)
				return nil, fmt.Errorf("reverse proxy route %s has no backends", routeCfg.Path)
			}

			tlsCfg, err := reverseBackendTLSConfig(routeCfg)
			if err != nil {
				closeReverseRouteLogs(routes)
				return nil, err
			}

			compiled := &compiledReverseRoute{
				hostPattern: pattern,
				hostRegex:   hostRegex,
				pathRegex:   pathRegex,
				cfg:         routeCfg,
				tlsBackend:  routeCfg.TLSBackend,
				tlsConfig:   tlsCfg,
			}
			if err := setupReverseRouteLogger(compiled); err != nil {
				closeReverseRouteLogs(routes)
				return nil, err
			}
			routes = append(routes, compiled)
		}
	}
	return routes, nil
}

func setupReverseRouteLogger(route *compiledReverseRoute) error {
	if strings.TrimSpace(route.cfg.LogFile) == "" {
		return nil
	}
	logger := &log.Logger{
		Out:          os.Stderr,
		Formatter:    &log.TextFormatter{ForceColors: false, FullTimestamp: true, DisableQuote: true},
		Hooks:        make(log.LevelHooks),
		Level:        log.InfoLevel,
		ExitFunc:     os.Exit,
		ReportCaller: false,
	}
	if route.cfg.LogFile != "stderr" {
		file, err := os.OpenFile(route.cfg.LogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("reverse proxy open route log file %s: %w", route.cfg.LogFile, err)
		}
		if err := file.Chmod(0o600); err != nil {
			_ = file.Close()
			return fmt.Errorf("reverse proxy secure route log file %s: %w", route.cfg.LogFile, err)
		}
		route.logFile = file
		logger.Out = file
	}
	route.logger = logger
	return nil
}

func closeReverseRouteLogs(routes []*compiledReverseRoute) {
	for _, route := range routes {
		if route != nil && route.logFile != nil {
			_ = route.logFile.Close()
		}
	}
}

func (s *reverseProxyService) close() {
	if s == nil {
		return
	}
	s.cancel()
	if s.ln != nil {
		_ = s.ln.Close()
	}
	closeReverseRouteLogs(s.routes)
}

func (s *reverseProxyService) proxyHandler(w http.ResponseWriter, r *http.Request) {
	route, captures := s.matchRoute(r)
	if route == nil {
		http.NotFound(w, r)
		return
	}

	s.logRequest(route, r, "in")
	vars := buildReverseVars(r, captures)
	targetPath := route.cfg.Target
	if targetPath == "" {
		targetPath = r.URL.Path
	} else {
		targetPath = replaceReverseVars(targetPath, vars)
	}

	backend := s.pickBackend(route, route.cfg.Backends)
	if backend == "" {
		http.Error(w, "no backend available", http.StatusBadGateway)
		return
	}

	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		s.handleWebSocket(route, w, r, backend, targetPath, vars)
		return
	}

	s.handleHTTP(route, w, r, backend, targetPath, vars)
}

func (s *reverseProxyService) matchRoute(r *http.Request) (*compiledReverseRoute, []string) {
	host := r.Host
	if idx := strings.Index(host, ":"); idx > 0 {
		host = host[:idx]
	}

	for _, route := range s.routes {
		if !routeHostMatched(route, host) {
			continue
		}
		if route.pathRegex.MatchString(r.URL.Path) {
			matches := route.pathRegex.FindStringSubmatch(r.URL.Path)
			return route, matches[1:]
		}
	}
	return nil, nil
}

func routeHostMatched(route *compiledReverseRoute, host string) bool {
	if route.hostRegex != nil {
		return route.hostRegex.MatchString(host)
	}
	return route.hostPattern == "*" || route.hostPattern == host
}

func (s *reverseProxyService) pickBackend(route *compiledReverseRoute, backends []string) string {
	if len(backends) == 0 {
		return ""
	}
	routeKey := route.hostPattern + "::" + route.cfg.Path
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := s.rrCounter[routeKey] % len(backends)
	s.rrCounter[routeKey]++
	return backends[idx]
}

func buildReverseVars(r *http.Request, captures []string) map[string]string {
	vars := make(map[string]string)
	vars["scheme"] = "http"
	if r.TLS != nil {
		vars["scheme"] = "https"
	}
	vars["host"] = r.Host
	vars["hostname"] = r.Host
	if idx := strings.Index(r.Host, ":"); idx >= 0 {
		vars["hostname"] = r.Host[:idx]
	}
	vars["request_uri"] = r.RequestURI
	vars["uri"] = r.URL.Path
	vars["query_string"] = r.URL.RawQuery
	vars["request_method"] = r.Method
	vars["remote_addr"] = r.RemoteAddr
	vars["server_protocol"] = r.Proto

	clientIP := r.RemoteAddr
	if idx := strings.LastIndex(clientIP, ":"); idx > 0 {
		clientIP = clientIP[:idx]
	}
	vars["remote_host"] = clientIP
	vars["client_ip"] = clientIP

	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		vars["http_x_forwarded_for"] = xff
		if idx := strings.Index(xff, ","); idx > 0 {
			vars["client_ip"] = strings.TrimSpace(xff[:idx])
		} else {
			vars["client_ip"] = xff
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		vars["http_x_real_ip"] = xri
	}
	if ua := strings.TrimSpace(r.Header.Get("User-Agent")); ua != "" {
		vars["http_user_agent"] = ua
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		vars["http_referer"] = ref
	}
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		vars["content_type"] = ct
	}

	now := time.Now()
	vars["time_iso8601"] = now.Format(time.RFC3339)
	vars["time_local"] = now.Format("02/Jan/2006:15:04:05 -0700")
	vars["msec"] = fmt.Sprintf("%d.%03d", now.Unix(), now.Nanosecond()/1_000_000)

	for i, capture := range captures {
		vars[strconv.Itoa(i+1)] = capture
	}
	return vars
}

func replaceReverseVars(input string, vars map[string]string) string {
	out := reverseVarPatternBrace.ReplaceAllStringFunc(input, func(match string) string {
		key := match[2 : len(match)-1]
		if val, ok := vars[key]; ok {
			return val
		}
		return match
	})
	out = reverseVarPatternPlain.ReplaceAllStringFunc(out, func(match string) string {
		key := match[1:]
		if val, ok := vars[key]; ok {
			return val
		}
		return match
	})
	return out
}

func (s *reverseProxyService) handleHTTP(route *compiledReverseRoute, w http.ResponseWriter, r *http.Request, backend, targetPath string, vars map[string]string) {
	req := r.Clone(r.Context())
	req.URL.Path = targetPath
	req.RequestURI = ""

	upstreamHost := strings.TrimSpace(r.Host)
	if upstreamHost == "" {
		upstreamHost = reverseFallbackHost(backend)
	}
	scheme := "http"
	if route.tlsBackend {
		scheme = "https"
	}
	req.URL.Scheme = scheme
	req.URL.Host = upstreamHost
	req.Host = upstreamHost

	for _, h := range route.cfg.RemoveHeaders {
		req.Header.Del(h)
	}
	applyReverseOverHeaders(req, route.cfg.OverHeaders, vars, false)

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return s.dialBackend(ctx, backend)
		},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
	}
	if route.tlsBackend {
		transport.TLSClientConfig = route.tlsConfig.Clone()
		transport.TLSClientConfig.ServerName = reverseTLSserverName(req.Host)
	}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}

	s.logRequest(route, req, "out")
	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, "backend error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	s.logResponse(route, resp, "return")
	for k, v := range resp.Header {
		for _, vv := range v {
			w.Header().Add(k, vv)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *reverseProxyService) handleWebSocket(route *compiledReverseRoute, w http.ResponseWriter, r *http.Request, backend, targetPath string, vars map[string]string) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "server doesn't support hijacking", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		log.WithError(err).Warn("reverse proxy hijack failed")
		return
	}

	r.URL.Path = targetPath
	if strings.TrimSpace(r.Host) == "" {
		r.Host = reverseFallbackHost(backend)
	}
	r.Header.Set("Host", r.Host)
	for _, h := range route.cfg.RemoveHeaders {
		r.Header.Del(h)
	}
	applyReverseOverHeaders(r, route.cfg.OverHeaders, vars, true)

	backendConn, err := s.dialReverseBackend(r.Context(), route, backend, r.Host)
	if err != nil {
		_ = clientConn.Close()
		return
	}

	s.logRequest(route, r, "out")
	if err := r.Write(backendConn); err != nil {
		_ = clientConn.Close()
		_ = backendConn.Close()
		return
	}

	proxyBidirectionalCopy(clientConn, backendConn)
}

func reverseFallbackHost(backend string) string {
	trimmed := strings.TrimSpace(backend)
	switch {
	case strings.HasPrefix(trimmed, "/"), strings.HasPrefix(trimmed, "unix://"), strings.HasPrefix(trimmed, "@"), strings.HasPrefix(trimmed, "$"):
		return "localhost"
	default:
		return trimmed
	}
}

func applyReverseOverHeaders(req *http.Request, overHeaders []string, vars map[string]string, isWebSocket bool) {
	for _, kv := range overHeaders {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := http.CanonicalHeaderKey(strings.TrimSpace(parts[0]))
		value := replaceReverseVars(parts[1], vars)

		switch key {
		case "Host":
			req.Host = value
		case "Scheme":
			req.URL.Scheme = value
		case "Content-Length", "Transfer-Encoding":
			continue
		case "Connection":
			if isWebSocket {
				continue
			}
			req.Close = strings.EqualFold(value, "close")
		default:
			req.Header.Set(key, value)
		}
	}
}

func (s *reverseProxyService) dialBackend(ctx context.Context, backend string) (net.Conn, error) {
	if strings.HasPrefix(backend, "$") {
		if s.runtime == nil {
			return nil, fmt.Errorf("p2p backend requires runtime: %s", backend)
		}
		return dialP2PTarget(ctx, backend[1:], s.runtime)
	}
	return netVirtDial(ctx, backend)
}

func (s *reverseProxyService) dialReverseBackend(ctx context.Context, route *compiledReverseRoute, backend, serverName string) (net.Conn, error) {
	conn, err := s.dialBackend(ctx, backend)
	if err != nil {
		return nil, err
	}
	if !route.tlsBackend {
		return conn, nil
	}
	tlsCfg := route.tlsConfig.Clone()
	tlsCfg.ServerName = reverseTLSserverName(serverName)
	tlsConn := tls.Client(conn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("reverse proxy tls handshake: %w", err)
	}
	return tlsConn, nil
}

func (s *reverseProxyService) logRequest(route *compiledReverseRoute, r *http.Request, msg string) {
	if route.logger == nil {
		return
	}
	safeRequest := r.Clone(r.Context())
	safeURL := *r.URL
	safeURL.RawQuery = ""
	safeURL.ForceQuery = false
	safeURL.Fragment = ""
	safeRequest.URL = &safeURL
	safeRequest.RequestURI = safeURL.RequestURI()
	safeRequest.Header = selectHTTPLogHeaders(r.Header, requestLogHeaders)
	safeRequest.Trailer = nil
	dump, err := httputil.DumpRequest(safeRequest, false)
	if err != nil {
		log.WithError(err).Debug("reverse proxy dump request failed")
		return
	}
	route.logger.Printf("%s request:\n%s", msg, string(dump))
}

func (s *reverseProxyService) logResponse(route *compiledReverseRoute, resp *http.Response, msg string) {
	if route.logger == nil {
		return
	}
	safeResponse := new(http.Response)
	*safeResponse = *resp
	safeResponse.Header = selectHTTPLogHeaders(resp.Header, responseLogHeaders)
	safeResponse.Trailer = nil
	dump, err := httputil.DumpResponse(safeResponse, false)
	if err != nil {
		log.WithError(err).Debug("reverse proxy dump response failed")
		return
	}
	route.logger.Printf("%s response:\n%s", msg, string(dump))
}

var requestLogHeaders = map[string]struct{}{
	"Accept": {}, "Accept-Encoding": {}, "Connection": {}, "Content-Length": {},
	"Content-Type": {}, "Sec-Websocket-Key": {}, "Sec-Websocket-Protocol": {},
	"Sec-Websocket-Version": {}, "Upgrade": {}, "User-Agent": {},
}

var responseLogHeaders = map[string]struct{}{
	"Cache-Control": {}, "Connection": {}, "Content-Length": {}, "Content-Type": {},
	"Date": {}, "Etag": {}, "Last-Modified": {}, "Sec-Websocket-Accept": {},
	"Server": {}, "Upgrade": {},
}

func selectHTTPLogHeaders(headers http.Header, allowed map[string]struct{}) http.Header {
	safe := make(http.Header)
	for key, values := range headers {
		canonical := http.CanonicalHeaderKey(key)
		if _, ok := allowed[canonical]; ok {
			safe[canonical] = append([]string(nil), values...)
		}
	}
	return safe
}
