package service

import (
	"context"
	"crypto/tls"
	"fmt"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"pnet/config"
	"pnet/httptun"

	log "github.com/sirupsen/logrus"
)

type httpTunService struct {
	cancel    context.CancelFunc
	closeOnce sync.Once

	serverListener net.Listener
	serverHTTP     *http.Server
	serverHandler  *httptun.Server
	clients        []*httptun.Client
}

type httpTunServerRouter struct {
	tunnelBasePath string
	tunnelHandler  http.Handler
	proxyTarget    *url.URL
	proxyHandler   *httputil.ReverseProxy
}

// net/http and ReverseProxy may include request details in their diagnostics.
type httpTunErrorLog struct{}

func (httpTunErrorLog) Write(p []byte) (int, error) {
	log.Debug("httptun HTTP library reported an error")
	return len(p), nil
}

func logHTTPTunStarted(message string, fields log.Fields, listen string) {
	if addr, err := netip.ParseAddrPort(listen); err == nil {
		fields["listen"] = netip.AddrPortFrom(addr.Addr().WithZone(""), addr.Port()).String()
	}
	log.WithFields(fields).Info(message)
}

func startHttpTun(ctx context.Context, cfg config.HttpTunConfig) (*httpTunService, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	svcCtx, cancel := context.WithCancel(ctx)
	svc := &httpTunService{cancel: cancel}

	if cfg.Server.Enabled {
		idleTimeout, err := config.ParseHTTPTunDuration(cfg.Server.SessionIdleTimeout, 180*time.Second)
		if err != nil {
			cancel()
			return nil, err
		}
		dialTimeout, err := config.ParseHTTPTunDuration(cfg.Server.DialTimeout, 8*time.Second)
		if err != nil {
			cancel()
			return nil, err
		}
		rotateInterval, err := config.ParseHTTPTunDuration(cfg.Server.RotateInterval, 75*time.Second)
		if err != nil {
			cancel()
			return nil, err
		}
		uploadTimeout, err := cfg.Server.ParseUploadTimeout()
		if err != nil {
			cancel()
			return nil, err
		}
		statsInterval, err := cfg.Server.SessionStats.ParseInterval()
		if err != nil {
			cancel()
			return nil, err
		}

		h, err := httptun.NewServer(httptun.ServerConfig{
			TunnelPath:         cfg.Server.TunnelPath,
			AuthToken:          cfg.Server.AuthToken,
			AllowTargets:       cfg.Server.AllowTargets,
			SessionIdleTimeout: idleTimeout,
			MaxFrameSize:       cfg.Server.MaxFrameSize,
			MaxUploadSize:      cfg.Server.MaxUploadSize,
			RotateInterval:     rotateInterval,
			MaxSessions:        cfg.Server.MaxSessions,
			DialTimeout:        dialTimeout,
			UploadTimeout:      uploadTimeout,
			Dialer:             NetDialerWithTimeout(dialTimeout),
			SessionStats:       httptun.SessionStatsConfig{Enabled: cfg.Server.SessionStats.Enabled, Interval: statsInterval},
		})
		if err != nil {
			cancel()
			return nil, err
		}

		ln, err := NetListen(cfg.Server.Listen)
		if err != nil {
			h.Close()
			cancel()
			return nil, err
		}

		router, err := newHTTPTunServerRouter(cfg.Server.TunnelPath, cfg.Server.ProxyPass, h)
		if err != nil {
			_ = ln.Close()
			h.Close()
			cancel()
			return nil, err
		}

		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		httpSrv := &http.Server{
			Handler:           router,
			ErrorLog:          stdlog.New(httpTunErrorLog{}, "", 0),
			Protocols:         protocols,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		svc.serverHandler = h
		svc.serverListener = ln
		svc.serverHTTP = httpSrv

		go func() {
			if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
				log.Warn("pnet httptun server stopped with error")
			}
		}()
		logHTTPTunStarted("pnet httptun server started", log.Fields{"instance": h.LogInstance()}, ln.Addr().String())
		log.WithField("proxypass_enabled", cfg.Server.ProxyPass != "").Debug("pnet httptun server route configured")
	}

	for i, entry := range cfg.Clients {
		dialTimeout, err := config.ParseHTTPTunDuration(entry.DialTimeout, 8*time.Second)
		if err != nil {
			svc.close()
			cancel()
			return nil, err
		}
		requestTimeout, err := config.ParseHTTPTunDuration(entry.RequestTimeout, 20*time.Second)
		if err != nil {
			svc.close()
			cancel()
			return nil, err
		}
		statsInterval, err := entry.SessionStats.ParseInterval()
		if err != nil {
			svc.close()
			cancel()
			return nil, err
		}

		client, err := httptun.NewClient(httptun.ClientConfig{
			Name:              entry.Name,
			Listen:            entry.Listen,
			ListenFunc:        NetListen,
			ServerURL:         entry.ServerURL,
			TunnelPath:        entry.TunnelPath,
			Target:            entry.Target,
			AuthToken:         entry.AuthToken,
			EnableHTTP3:       entry.EnableHTTP3,
			ConnectionSharing: entry.EffectiveConnectionSharing(),
			Socks5Proxy:       entry.Socks5Proxy,
			EdgePrefer:        entry.EdgePrefer,
			EdgeIPs:           entry.EdgeIPs,
			EdgeFeedback:      entry.EdgeFeedback,
			SessionStats:      httptun.SessionStatsConfig{Enabled: entry.SessionStats.Enabled, Interval: statsInterval},
			DialTimeout:       dialTimeout,
			MaxFrameSize:      entry.MaxFrameSize,
			MaxUploadSize:     entry.MaxUploadSize,
			RequestTimeout:    requestTimeout,
		})
		if err != nil {
			svc.close()
			cancel()
			return nil, fmt.Errorf("create httptun client[%d]: %w", i, err)
		}
		if err := client.Start(svcCtx); err != nil {
			client.Close()
			svc.close()
			cancel()
			return nil, fmt.Errorf("start httptun client[%d]: %w", i, err)
		}
		svc.clients = append(svc.clients, client)
		logHTTPTunStarted("pnet httptun client started", log.Fields{"instance": client.LogInstance(), "client_index": i}, client.ListenAddr())
	}

	go func() {
		<-svcCtx.Done()
		svc.close()
	}()
	return svc, nil
}

func newHTTPTunServerRouter(tunnelPath, proxyPass string, tunnelHandler http.Handler) (*httpTunServerRouter, error) {
	base := "/" + strings.Trim(strings.TrimPrefix(strings.TrimSpace(tunnelPath), "/"), "/")
	if base == "/" {
		return nil, fmt.Errorf("tunnel path is required")
	}

	router := &httpTunServerRouter{tunnelBasePath: base, tunnelHandler: tunnelHandler}
	proxyPass = strings.TrimSpace(proxyPass)
	if proxyPass == "" {
		return router, nil
	}

	target, err := url.Parse(proxyPass)
	if err != nil {
		return nil, fmt.Errorf("parse httptun proxypass: %w", err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ErrorLog = stdlog.New(httpTunErrorLog{}, "", 0)
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		req.Host = target.Host
	}
	router.proxyTarget = target
	router.proxyHandler = proxy
	return router, nil
}

func (h *httpTunServerRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.isTunnelPath(r.URL.Path) {
		log.WithField("route", "tunnel").Debug("httptun router dispatch")
		h.tunnelHandler.ServeHTTP(w, r)
		return
	}
	if h.proxyHandler == nil {
		log.WithField("route", "not_found").Debug("httptun router dispatch")
		http.NotFound(w, r)
		return
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		log.WithField("route", "proxypass_websocket").Debug("httptun router dispatch")
		h.proxyWebSocket(w, r)
		return
	}
	log.WithField("route", "proxypass_http").Debug("httptun router dispatch")
	h.proxyHandler.ServeHTTP(w, r)
}

func (h *httpTunServerRouter) isTunnelPath(path string) bool {
	return path == h.tunnelBasePath || strings.HasPrefix(path, h.tunnelBasePath+"/")
}

func (h *httpTunServerRouter) proxyWebSocket(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "server doesn't support hijacking", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		log.Warn("httptun proxypass websocket hijack failed")
		return
	}

	targetURL := h.proxyTarget.ResolveReference(&url.URL{Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery})
	backendConn, err := dialHTTPProxyBackend(r.Context(), targetURL)
	if err != nil {
		log.Warn("httptun proxypass websocket dial backend failed")
		_ = clientConn.Close()
		return
	}

	outReq := r.Clone(r.Context())
	outReq.URL = targetURL
	outReq.Host = targetURL.Host
	outReq.Header = r.Header.Clone()
	outReq.Header.Set("Host", targetURL.Host)
	if outReq.Header.Get("Origin") == "" && strings.EqualFold(targetURL.Scheme, "https") {
		outReq.Header.Set("Origin", "https://"+targetURL.Host)
	}

	if err := outReq.Write(backendConn); err != nil {
		log.Warn("httptun proxypass websocket write request failed")
		_ = clientConn.Close()
		_ = backendConn.Close()
		return
	}
	proxyBidirectionalCopy(clientConn, backendConn)
}

func dialHTTPProxyBackend(ctx context.Context, target *url.URL) (net.Conn, error) {
	port := target.Port()
	if port == "" {
		switch strings.ToLower(target.Scheme) {
		case "https":
			port = "443"
		default:
			port = "80"
		}
	}
	addr := net.JoinHostPort(target.Hostname(), port)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	switch strings.ToLower(target.Scheme) {
	case "https":
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: target.Hostname()}}
		return tlsDialer.DialContext(ctx, "tcp", addr)
	default:
		return dialer.DialContext(ctx, "tcp", addr)
	}
}

func (s *httpTunService) close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		for i := range s.clients {
			s.clients[i].Close()
		}
		s.clients = nil
		if s.serverHandler != nil {
			s.serverHandler.Close()
			s.serverHandler = nil
		}
		if s.serverHTTP != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = s.serverHTTP.Shutdown(shutdownCtx)
			cancel()
			s.serverHTTP = nil
		}
		if s.serverListener != nil {
			_ = s.serverListener.Close()
			s.serverListener = nil
		}
	})
}
