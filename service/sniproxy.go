// sniproxy implements an SNI-based TCP proxy.
//
// It peeks at the first bytes of a TLS ClientHello to extract the SNI
// hostname, then routes the full TCP stream (including the peeked bytes)
// to the appropriate backend.
//
// Backends can be plain TCP/Unix/virtual addresses, or explicit p2p targets
// using "$peer_name/resource_name".
//
// Route table: explicit routes in SniProxyConfig.Routes are checked first
// (longest/exact match wins).  A route with plain_backend:true causes the proxy
// to terminate TLS (using the route's tls_cert/tls_key) and forward the
// decrypted stream to the backend over plain TCP.  Each route can carry its own
// certificate, so different SNI hostnames can present different certs.
//
// The SNI is parsed without go's crypto/tls (which would consume the ClientHello).
// We use a minimal TLS record peeker instead.

package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	"pnet/config"

	log "github.com/sirupsen/logrus"
)

// resolvedRoute is a SniRouteConfig with a pre-loaded TLS certificate (if any).
type resolvedRoute struct {
	config.SniRouteConfig
	cert     *tls.Certificate // non-nil when PlainBackend is true
	clientCA *x509.CertPool   // non-nil when mTLS is enabled for PlainBackend
}

// sniProxyService manages a running SNI proxy listener.
type sniProxyService struct {
	ln     net.Listener
	cancel context.CancelFunc
	routes []resolvedRoute
}

func (r resolvedRoute) terminatesTLS() bool {
	return r.PlainBackend || r.TLSBridge
}

func (r resolvedRoute) requiresClientMTLS() bool {
	return r.terminatesTLS() && strings.TrimSpace(r.TlsClientCA) != ""
}

func resolveRouteDefaults(proxyCfg config.SniProxyConfig, route config.SniRouteConfig) config.SniRouteConfig {
	resolved := route
	if strings.TrimSpace(resolved.TlsCert) == "" && strings.TrimSpace(resolved.TlsKey) == "" {
		resolved.TlsCert = proxyCfg.TlsCert
		resolved.TlsKey = proxyCfg.TlsKey
	}
	if strings.TrimSpace(resolved.TlsClientCA) == "" {
		resolved.TlsClientCA = proxyCfg.TlsClientCA
	}
	return resolved
}

func startSniProxy(ctx context.Context, cfg config.SniProxyConfig, runtime *nodeRuntime) (*sniProxyService, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	listen := cfg.Listen
	if listen == "" {
		listen = "0.0.0.0:8443"
	}
	cfg.Listen = listen
	ln, err := NetListen(listen)
	if err != nil {
		return nil, fmt.Errorf("sni proxy listen %s: %w", listen, err)
	}

	routes := make([]resolvedRoute, 0, len(cfg.Routes))
	for _, r := range cfg.Routes {
		resolved := resolveRouteDefaults(cfg, r)
		rr := resolvedRoute{SniRouteConfig: resolved}
		if resolved.PlainBackend && resolved.TLSBridge {
			ln.Close()
			return nil, fmt.Errorf("sni proxy: route %q sets both plain_backend and tls_bridge", resolved.SNI)
		}
		if rr.terminatesTLS() {
			cert, err := loadOrGenerateRouteCert(resolved)
			if err != nil {
				ln.Close()
				return nil, err
			}
			rr.cert = &cert
			if rr.requiresClientMTLS() {
				clientCA, err := loadRouteClientCA(resolved)
				if err != nil {
					ln.Close()
					return nil, err
				}
				rr.clientCA = clientCA
			}
		}
		routes = append(routes, rr)
	}

	svcCtx, cancel := context.WithCancel(ctx)
	svc := &sniProxyService{ln: ln, cancel: cancel, routes: routes}
	log.WithField("listen", listen).Info("pnet sni proxy started")
	go svc.serve(svcCtx, runtime)
	return svc, nil
}

func loadOrGenerateRouteCert(route config.SniRouteConfig) (tls.Certificate, error) {
	if route.TlsCert == "" && route.TlsKey == "" {
		cert, err := generateSelfSignedRouteCert(route.SNI)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("sni proxy: generate self-signed cert for route %q: %w", route.SNI, err)
		}
		log.WithFields(log.Fields{
			"sni":     route.SNI,
			"backend": route.Backend,
		}).Warn("sni proxy: tls-terminating route missing tls_cert/tls_key, generated self-signed certificate")
		return cert, nil
	}
	if route.TlsCert == "" || route.TlsKey == "" {
		return tls.Certificate{}, fmt.Errorf("sni proxy: route %q must set both tls_cert and tls_key or neither", route.SNI)
	}
	cert, err := tls.LoadX509KeyPair(route.TlsCert, route.TlsKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("sni proxy: load cert for route %q: %w", route.SNI, err)
	}
	return cert, nil
}

func loadRouteClientCA(route config.SniRouteConfig) (*x509.CertPool, error) {
	if strings.TrimSpace(route.TlsClientCA) == "" {
		return nil, nil
	}
	pemBytes, err := os.ReadFile(route.TlsClientCA)
	if err != nil {
		return nil, fmt.Errorf("sni proxy: load client CA for route %q: %w", route.SNI, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("sni proxy: parse client CA for route %q: no certificates found in %s", route.SNI, route.TlsClientCA)
	}
	return pool, nil
}

func backendTLSConfig(route *resolvedRoute) (*tls.Config, error) {
	tlsCfg := &tls.Config{ServerName: route.SNI}
	if strings.TrimSpace(route.TlsCert) == "" {
		tlsCfg.InsecureSkipVerify = true
		return tlsCfg, nil
	}
	pemBytes, err := os.ReadFile(route.TlsCert)
	if err != nil {
		return nil, fmt.Errorf("sni proxy: load backend trust cert for route %q: %w", route.SNI, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("sni proxy: parse backend trust cert for route %q: no certificates found in %s", route.SNI, route.TlsCert)
	}
	tlsCfg.RootCAs = pool
	return tlsCfg, nil
}

func dialSNITLSBackend(ctx context.Context, route *resolvedRoute, runtime *nodeRuntime) (net.Conn, error) {
	rawConn, err := dialSNIBackend(ctx, route.Backend, runtime)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := backendTLSConfig(route)
	if err != nil {
		rawConn.Close()
		return nil, err
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		rawConn.Close()
		return nil, fmt.Errorf("sni proxy: tls bridge handshake for route %q: %w", route.SNI, err)
	}
	return tlsConn, nil
}

func generateSelfSignedRouteCert(serverName string) (tls.Certificate, error) {
	serverName = strings.TrimSpace(serverName)
	if serverName == "" {
		return tls.Certificate{}, fmt.Errorf("empty SNI")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate serial: %w", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: serverName,
		},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(serverName); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{serverName}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        tpl,
	}, nil
}

// findRoute returns the first route whose SNI pattern matches sni.
// Exact matches are tried before wildcard matches.
func (s *sniProxyService) findRoute(sni string) *resolvedRoute {
	// Exact pass first.
	for i := range s.routes {
		if s.routes[i].SNI == sni {
			return &s.routes[i]
		}
	}
	// Wildcard pass: "*.example.com" matches "foo.example.com".
	for i := range s.routes {
		pat := s.routes[i].SNI
		if strings.HasPrefix(pat, "*.") && strings.HasSuffix(sni, pat[1:]) {
			return &s.routes[i]
		}
	}
	return nil
}

func (s *sniProxyService) close() {
	if s == nil {
		return
	}
	s.cancel()
	s.ln.Close()
}

func (s *sniProxyService) serve(ctx context.Context, runtime *nodeRuntime) {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				log.WithError(err).Warn("sni proxy accept error")
				return
			}
		}
		go handleSNIConn(ctx, conn, s, runtime)
	}
}

// peekConn wraps a net.Conn and re-injects peeked bytes on first Read.
type peekConn struct {
	net.Conn
	peeked []byte
	pos    int
}

func (p *peekConn) Read(b []byte) (int, error) {
	if p.pos < len(p.peeked) {
		n := copy(b, p.peeked[p.pos:])
		p.pos += n
		return n, nil
	}
	return p.Conn.Read(b)
}

func handleSNIConn(ctx context.Context, conn net.Conn, svc *sniProxyService, runtime *nodeRuntime) {
	defer conn.Close()

	// Read enough bytes to parse a TLS ClientHello. 1024 bytes is more than
	// sufficient for the SNI extension in typical handshakes.
	peek := make([]byte, 1024)
	n, err := conn.Read(peek)
	if err != nil || n == 0 {
		return
	}
	peek = peek[:n]

	sni, err := extractSNI(peek)
	if err != nil || sni == "" {
		log.WithError(err).Debug("sni proxy: no SNI found, dropping connection")
		return
	}

	// Re-assemble the full stream via peekConn so passthrough backends see the
	// ClientHello.  For TLS termination we also wrap with peekConn so the
	// tls.Server can read the ClientHello from the beginning.
	fullConn := &peekConn{Conn: conn, peeked: peek}

	logger := log.WithField("sni", sni)

	var remote net.Conn

	route := svc.findRoute(sni)
	if route == nil {
		logger.Debug("sni proxy: no matching route, dropping connection")
		return
	}

	if route.terminatesTLS() {
		// TLS termination: complete handshake with client using the
		// route's own certificate, then forward decrypted bytes to the
		// configured backend over plain TCP or a new TLS session.
		tlsCfg := &tls.Config{Certificates: []tls.Certificate{*route.cert}}
		if route.requiresClientMTLS() {
			tlsCfg.ClientCAs = route.clientCA
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
		tlsConn := tls.Server(fullConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			logger.WithError(err).Debug("sni proxy: tls handshake failed")
			return
		}
		defer tlsConn.Close()
		if route.TLSBridge {
			remote, err = dialSNITLSBackend(ctx, route, runtime)
			if err != nil {
				logger.WithError(err).Debug("sni proxy: tls bridge backend dial failed")
				return
			}
		} else {
			remote, err = dialSNIBackend(ctx, route.Backend, runtime)
			if err != nil {
				logger.WithError(err).Debug("sni proxy: plain backend dial failed")
				return
			}
		}
		defer remote.Close()
		bridge(tlsConn, remote)
		return
	}

	// TLS passthrough: forward raw bytes (including ClientHello) to
	// the explicitly configured backend, which must speak TLS itself.
	remote, err = dialSNIBackend(ctx, route.Backend, runtime)
	if err != nil {
		logger.WithError(err).Debug("sni proxy: passthrough dial failed")
		return
	}
	defer remote.Close()
	bridge(fullConn, remote)
}

func dialSNIBackend(ctx context.Context, backend string, runtime *nodeRuntime) (net.Conn, error) {
	if strings.HasPrefix(backend, "$") {
		if runtime == nil {
			return nil, fmt.Errorf("p2p backend requires runtime: %s", backend)
		}
		return dialP2PTarget(ctx, backend[1:], runtime)
	}
	return netVirtDial(ctx, backend)
}

// bridge copies data bidirectionally between a and b until either side closes.
func bridge(a, b net.Conn) {
	proxyBidirectionalCopy(a, b)
}

// extractSNI parses a raw TLS ClientHello and returns the SNI hostname.
// Returns ("", nil) if the ClientHello contains no SNI extension.
// Returns ("", err) if the data is too short or malformed.
func extractSNI(data []byte) (string, error) {
	// TLS record header: content_type(1) + version(2) + length(2) = 5 bytes
	if len(data) < 5 {
		return "", fmt.Errorf("too short for TLS record")
	}
	if data[0] != 0x16 { // content_type == handshake
		return "", fmt.Errorf("not a TLS handshake record")
	}
	// data[1:3] = TLS version (ignored)
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	if len(data) < 5+recLen {
		// May have more data, but work with what we have
	}
	// Handshake message: type(1) + length(3) + client_hello
	if len(data) < 9 {
		return "", fmt.Errorf("too short for handshake header")
	}
	if data[5] != 0x01 { // ClientHello
		return "", fmt.Errorf("not a ClientHello")
	}
	// Skip: handshake type(1) + length(3) + version(2) + random(32) = 38 bytes after record header
	offset := 5 + 4 + 2 + 32 // = 43
	if len(data) < offset+1 {
		return "", fmt.Errorf("data too short: session id length")
	}
	sessionIDLen := int(data[offset])
	offset += 1 + sessionIDLen
	if len(data) < offset+2 {
		return "", fmt.Errorf("data too short: cipher suites length")
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2 + cipherSuitesLen
	if len(data) < offset+1 {
		return "", fmt.Errorf("data too short: compression methods length")
	}
	compressionMethodsLen := int(data[offset])
	offset += 1 + compressionMethodsLen
	if len(data) < offset+2 {
		// No extensions
		return "", nil
	}
	extensionsLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2
	end := offset + extensionsLen
	if end > len(data) {
		end = len(data)
	}
	for offset+4 <= end {
		extType := binary.BigEndian.Uint16(data[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		offset += 4
		if extType == 0x0000 { // SNI extension
			// server_name_list_length(2) + type(1) + name_length(2) + name
			if offset+5 > end {
				break
			}
			// skip list length (2 bytes) and name_type (1 byte)
			nameLen := int(binary.BigEndian.Uint16(data[offset+3 : offset+5]))
			if offset+5+nameLen > end {
				break
			}
			return string(data[offset+5 : offset+5+nameLen]), nil
		}
		offset += extLen
	}
	return "", nil
}
