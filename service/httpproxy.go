// httpproxy implements an HTTP proxy.
//
// CONNECT requests are tunnelled. Plain HTTP requests are forwarded to the
// target origin server.
//
// The listen address supports TCP ("127.0.0.1:8080") and Unix sockets
// ("/run/httpproxy.sock" or "unix:///run/httpproxy.sock").
//
// CONNECT targets are dialled as plain TCP destinations, optionally through
// an upstream SOCKS5 proxy.

package service

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"pnet/config"

	log "github.com/sirupsen/logrus"
)

// httpProxyService manages a running HTTP proxy listener.
type httpProxyService struct {
	ln     net.Listener
	cancel context.CancelFunc
}

func startHttpProxy(ctx context.Context, cfg config.HttpProxyConfig, runtime *nodeRuntime) (*httpProxyService, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	listen := cfg.Listen
	if listen == "" {
		listen = "127.0.0.1:8080"
	}
	ln, err := NetListen(listen)
	if err != nil {
		return nil, fmt.Errorf("http proxy listen %s: %w", listen, err)
	}
	svcCtx, cancel := context.WithCancel(ctx)
	svc := &httpProxyService{ln: ln, cancel: cancel}
	log.WithField("listen", listen).Info("pnet http proxy started")
	if cfg.Socks5Proxy != "" {
		log.WithField("socks5_proxy", cfg.Socks5Proxy).Debug("pnet http proxy upstream configured")
	}
	go svc.serve(svcCtx, cfg.Socks5Proxy, runtime)
	return svc, nil
}

func (s *httpProxyService) close() {
	if s == nil {
		return
	}
	s.cancel()
	s.ln.Close()
}

func (s *httpProxyService) serve(ctx context.Context, socks5Proxy string, runtime *nodeRuntime) {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				log.WithError(err).Warn("http proxy accept error")
				return
			}
		}
		go handleHTTPProxyConn(ctx, conn, socks5Proxy, runtime)
	}
}

func handleHTTPProxyConn(ctx context.Context, conn net.Conn, socks5Proxy string, runtime *nodeRuntime) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method != http.MethodConnect {
		handlePlainHTTPRequest(ctx, conn, br, req, socks5Proxy, runtime)
		return
	}

	hostport := req.Host
	var remote net.Conn
	if socks5Proxy != "" {
		remote, err = dialViaSocks5(ctx, socks5Proxy, hostport, runtime)
	} else {
		if runtime != nil {
			hostport, err = runtime.rewriteHostPort(hostport)
			if err != nil {
				log.WithError(err).WithField("target", hostport).Debug("http proxy host.pnet rewrite failed")
				fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
				return
			}
		}
		d := &net.Dialer{}
		remote, err = d.DialContext(ctx, "tcp", hostport)
	}
	if err != nil {
		log.WithError(err).WithField("target", hostport).Debug("http proxy dial failed")
		fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer remote.Close()

	fmt.Fprintf(conn, "HTTP/1.1 200 Connection established\r\n\r\n")

	// Drain any bytes already buffered by bufio.Reader.
	buffered := br.Buffered()
	if buffered > 0 {
		buf := make([]byte, buffered)
		br.Read(buf)      //nolint:errcheck
		remote.Write(buf) //nolint:errcheck
	}

	proxyBidirectionalCopy(conn, remote)
}

func handlePlainHTTPRequest(ctx context.Context, client net.Conn, buffered *bufio.Reader, req *http.Request, socks5Proxy string, runtime *nodeRuntime) {
	remote, err := dialHTTPProxyTarget(ctx, socks5Proxy, requestTargetHostPort(req, "80"), runtime)
	if err != nil {
		log.WithError(err).WithField("target", req.Host).Debug("http proxy dial failed")
		fmt.Fprintf(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer remote.Close()

	if buffered.Buffered() > 0 {
		req.Body = io.NopCloser(io.MultiReader(buffered, req.Body))
	}
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Close = true

	if err := req.Write(remote); err != nil {
		log.WithError(err).WithField("target", req.Host).Debug("http proxy write request failed")
		fmt.Fprintf(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}

	resp, err := http.ReadResponse(bufio.NewReader(remote), req)
	if err != nil {
		log.WithError(err).WithField("target", req.Host).Debug("http proxy read response failed")
		fmt.Fprintf(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	resp.Close = true
	resp.Header.Del("Proxy-Connection")
	resp.Write(client) //nolint:errcheck
}

func dialHTTPProxyTarget(ctx context.Context, socks5Proxy, hostport string, runtime *nodeRuntime) (net.Conn, error) {
	if runtime != nil {
		rewritten, err := runtime.rewriteHostPort(hostport)
		if err != nil {
			return nil, err
		}
		hostport = rewritten
	}
	if socks5Proxy != "" {
		return dialViaSocks5(ctx, socks5Proxy, hostport, runtime)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", hostport)
}

func requestTargetHostPort(req *http.Request, defaultPort string) string {
	hostport := strings.TrimSpace(req.Host)
	if hostport == "" && req.URL != nil {
		hostport = strings.TrimSpace(req.URL.Host)
	}
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	return net.JoinHostPort(hostport, defaultPort)
}
