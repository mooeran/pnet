package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pnet/config"
)

func initVirtTestNet(t *testing.T) {
	t.Helper()
	if VSMgr == nil {
		InitVSMgr(context.Background())
	}
	t.Cleanup(func() {
		if VSMgr != nil {
			_ = VSMgr.Close()
			VSMgr = nil
		}
	})
}

// selfSignedCert generates a self-signed TLS certificate for the given hostname
// and writes the PEM files into dir.  Returns cert path and key path.
func selfSignedCert(t *testing.T, dir, hostname string) (certFile, keyFile string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: hostname},
		DNSNames:     []string{hostname},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	cf, _ := os.Create(certFile)
	pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: der}) //nolint:errcheck
	cf.Close()
	kb, _ := x509.MarshalECPrivateKey(priv)
	kf, _ := os.Create(keyFile)
	pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}) //nolint:errcheck
	kf.Close()
	return certFile, keyFile
}

func writeCertAndKey(t *testing.T, dir, prefix string, certDER []byte, priv *ecdsa.PrivateKey) (certFile, keyFile string) {
	t.Helper()
	certFile = filepath.Join(dir, prefix+".crt")
	keyFile = filepath.Join(dir, prefix+".key")

	cf, err := os.Create(certFile)
	if err != nil {
		t.Fatalf("create cert file: %v", err)
	}
	defer cf.Close()
	if err := pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}); err != nil {
		t.Fatalf("encode cert: %v", err)
	}

	kb, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	kf, err := os.Create(keyFile)
	if err != nil {
		t.Fatalf("create key file: %v", err)
	}
	defer kf.Close()
	if err := pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}); err != nil {
		t.Fatalf("encode key: %v", err)
	}

	return certFile, keyFile
}

func createTestCA(t *testing.T, dir string) (certFile, keyFile string, cert *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	certFile, keyFile = writeCertAndKey(t, dir, "ca", der, key)
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	return certFile, keyFile, cert, key
}

func issueSignedCert(t *testing.T, dir, prefix, commonName string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, usages []x509.ExtKeyUsage) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     []string{commonName},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usages,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create signed cert: %v", err)
	}
	return writeCertAndKey(t, dir, prefix, der, key)
}

// startPlainEchoServer starts a plain-TCP echo server and returns its address.
func startPlainEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("plain echo listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c) //nolint:errcheck
		}
	}()
	return ln.Addr().String()
}

// startTLSEchoServer starts a TLS echo server using cert and returns its address.
func startTLSEchoServer(t *testing.T, certFile, keyFile string) string {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load tls cert: %v", err)
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls echo listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c) //nolint:errcheck
		}
	}()
	return ln.Addr().String()
}

// buildClientHello constructs a minimal TLS 1.2 ClientHello containing the
// given SNI hostname.  Used to feed the sniproxy's SNI extractor.
func buildClientHello(sni string) []byte {
	// We build a real TLS ClientHello by dialing a dummy listener and capturing
	// the bytes it sends.  This is simpler than hand-rolling the record.
	srv, _ := net.Listen("tcp", "127.0.0.1:0")
	defer srv.Close()
	done := make(chan []byte, 1)
	go func() {
		c, err := srv.Accept()
		if err != nil {
			done <- nil
			return
		}
		defer c.Close()
		buf := make([]byte, 2048)
		n, _ := c.Read(buf)
		done <- buf[:n]
	}()
	cfg := &tls.Config{ServerName: sni, InsecureSkipVerify: true} //nolint:gosec
	conn, err := tls.Dial("tcp", srv.Addr().String(), cfg)
	if err == nil {
		conn.Close()
	}
	return <-done
}

// TestSniProxy_TLSTermination verifies that a route with plain_backend:true
// terminates TLS at the proxy and forwards plain TCP to the backend.
func TestSniProxy_TLSTermination(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir, "app.example.com")

	// Plain TCP echo backend.
	backendAddr := startPlainEchoServer(t)

	cfg := config.SniProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: []config.SniRouteConfig{
			{SNI: "app.example.com", Backend: backendAddr, PlainBackend: true, TlsCert: certFile, TlsKey: keyFile},
		},
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	ln.Close() // startSniProxy will re-bind

	cfg.Listen = proxyAddr
	svc, err := startSniProxy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatalf("startSniProxy: %v", err)
	}
	t.Cleanup(func() { svc.close() })

	// Client connects to proxy with TLS.
	proxyCert, _ := tls.LoadX509KeyPair(certFile, keyFile)
	rootPool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(proxyCert.Certificate[0])
	rootPool.AddCert(leaf)
	clientCfg := &tls.Config{ServerName: "app.example.com", RootCAs: rootPool}
	conn, err := tls.Dial("tcp", proxyAddr, clientCfg)
	if err != nil {
		t.Fatalf("tls dial proxy: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello-plain-backend")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: got %q want %q", buf, msg)
	}
}

func TestSniProxy_TLSTerminationVirtualBackend(t *testing.T) {
	initVirtTestNet(t)
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir, "app.example.com")

	backendLn, err := NetListen("@sniproxy-backend")
	if err != nil {
		t.Fatalf("listen virtual backend: %v", err)
	}
	t.Cleanup(func() { backendLn.Close() })
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c) //nolint:errcheck
		}
	}()

	cfg := config.SniProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: []config.SniRouteConfig{
			{SNI: "app.example.com", Backend: "@sniproxy-backend", PlainBackend: true, TlsCert: certFile, TlsKey: keyFile},
		},
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	ln.Close()

	cfg.Listen = proxyAddr
	svc, err := startSniProxy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatalf("startSniProxy: %v", err)
	}
	t.Cleanup(func() { svc.close() })

	proxyCert, _ := tls.LoadX509KeyPair(certFile, keyFile)
	rootPool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(proxyCert.Certificate[0])
	rootPool.AddCert(leaf)
	clientCfg := &tls.Config{ServerName: "app.example.com", RootCAs: rootPool}
	conn, err := tls.Dial("tcp", proxyAddr, clientCfg)
	if err != nil {
		t.Fatalf("tls dial proxy: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello-virt-backend")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: got %q want %q", buf, msg)
	}
}

func TestSniProxy_VirtualListenPassthrough(t *testing.T) {
	initVirtTestNet(t)
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir, "db.example.com")
	backendAddr := startTLSEchoServer(t, certFile, keyFile)

	cfg := config.SniProxyConfig{
		Enabled: true,
		Listen:  "@sniproxy-listen",
		Routes:  []config.SniRouteConfig{{SNI: "db.example.com", Backend: backendAddr}},
	}

	svc, err := startSniProxy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatalf("startSniProxy: %v", err)
	}
	t.Cleanup(func() { svc.close() })

	rootPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(rootPEM) {
		t.Fatal("append root cert")
	}

	dialer := NetDialerWithTimeout(3 * time.Second)
	rawConn, err := dialer.DialContext(t.Context(), "tcp", cfg.Listen)
	if err != nil {
		t.Fatalf("dial virtual listener: %v", err)
	}
	defer rawConn.Close()
	client := tls.Client(rawConn, &tls.Config{ServerName: "db.example.com", RootCAs: rootPool})
	if err := client.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("tls handshake over virtual listener: %v", err)
	}
	defer client.Close()

	msg := []byte("hello-virt-listen")
	if _, err := client.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	client.SetDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: got %q want %q", buf, msg)
	}
}

func TestSniProxy_ExplicitPNetRoutePassthrough(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir, "db.pnet")
	backendAddr := startTLSEchoServer(t, certFile, keyFile)

	cfg := config.SniProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes:  []config.SniRouteConfig{{SNI: "db.pnet", Backend: backendAddr}},
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	ln.Close()

	cfg.Listen = proxyAddr
	svc, err := startSniProxy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatalf("startSniProxy: %v", err)
	}
	t.Cleanup(func() { svc.close() })

	rootPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(rootPEM) {
		t.Fatal("append root cert")
	}

	client, err := tls.Dial("tcp", proxyAddr, &tls.Config{ServerName: "db.pnet", RootCAs: rootPool})
	if err != nil {
		t.Fatalf("tls dial proxy: %v", err)
	}
	defer client.Close()

	msg := []byte("hello-explicit-pnet-route")
	if _, err := client.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	client.SetDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: got %q want %q", buf, msg)
	}
}

func TestSniProxy_TLSTerminationAutoSelfSigned(t *testing.T) {
	backendAddr := startPlainEchoServer(t)

	cfg := config.SniProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: []config.SniRouteConfig{
			{SNI: "auto.example.com", Backend: backendAddr, PlainBackend: true},
		},
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	ln.Close()

	cfg.Listen = proxyAddr
	svc, err := startSniProxy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatalf("startSniProxy: %v", err)
	}
	t.Cleanup(func() { svc.close() })

	if len(svc.routes) != 1 || svc.routes[0].cert == nil {
		t.Fatal("expected auto-generated certificate for route")
	}
	rootPool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(svc.routes[0].cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse generated cert: %v", err)
	}
	rootPool.AddCert(leaf)

	conn, err := tls.Dial("tcp", proxyAddr, &tls.Config{
		ServerName: "auto.example.com",
		RootCAs:    rootPool,
	})
	if err != nil {
		t.Fatalf("tls dial proxy: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello-auto-cert")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: got %q want %q", buf, msg)
	}
}

func TestSniProxy_TLSTerminationUsesGlobalTLSDefaults(t *testing.T) {
	dir := t.TempDir()
	serverCertFile, serverKeyFile := selfSignedCert(t, dir, "app.example.com")
	caCertFile, _, caCert, caKey := createTestCA(t, dir)
	clientCertFile, clientKeyFile := issueSignedCert(t, dir, "client", "client.example", caCert, caKey, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	backendAddr := startPlainEchoServer(t)
	cfg := config.SniProxyConfig{
		Enabled:     true,
		Listen:      "127.0.0.1:0",
		TlsCert:     serverCertFile,
		TlsKey:      serverKeyFile,
		TlsClientCA: caCertFile,
		Routes: []config.SniRouteConfig{
			{SNI: "app.example.com", Backend: backendAddr, PlainBackend: true},
		},
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	ln.Close()

	cfg.Listen = proxyAddr
	svc, err := startSniProxy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatalf("startSniProxy: %v", err)
	}
	t.Cleanup(func() { svc.close() })

	if len(svc.routes) != 1 {
		t.Fatalf("unexpected routes len: %d", len(svc.routes))
	}
	if svc.routes[0].TlsCert != serverCertFile || svc.routes[0].TlsKey != serverKeyFile || svc.routes[0].TlsClientCA != caCertFile {
		t.Fatalf("global defaults were not applied to route: %+v", svc.routes[0].SniRouteConfig)
	}
	if svc.routes[0].clientCA == nil {
		t.Fatal("client CA should be loaded for terminating route with tls_client_ca")
	}

	proxyCert, err := tls.LoadX509KeyPair(serverCertFile, serverKeyFile)
	if err != nil {
		t.Fatalf("load server cert: %v", err)
	}
	serverPool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(proxyCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse server cert: %v", err)
	}
	serverPool.AddCert(leaf)

	conn, err := tls.Dial("tcp", proxyAddr, &tls.Config{
		ServerName: "app.example.com",
		RootCAs:    serverPool,
	})
	if err != nil {
		t.Fatalf("unexpected dial error before I/O: %v", err)
	}
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, writeErr := conn.Write([]byte("probe"))
	buf := make([]byte, 1)
	_, readErr := conn.Read(buf)
	conn.Close()
	if writeErr == nil && readErr == nil {
		t.Fatal("expected connection failure without client certificate")
	}

	clientCert, err := tls.LoadX509KeyPair(clientCertFile, clientKeyFile)
	if err != nil {
		t.Fatalf("load client cert: %v", err)
	}
	conn, err = tls.Dial("tcp", proxyAddr, &tls.Config{
		ServerName:   "app.example.com",
		RootCAs:      serverPool,
		Certificates: []tls.Certificate{clientCert},
	})
	if err != nil {
		t.Fatalf("tls dial with client cert: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello-global-defaults")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	resp := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(resp) != string(msg) {
		t.Fatalf("echo mismatch: got %q want %q", resp, msg)
	}
}

func TestSniProxy_TLSTerminationMTLS(t *testing.T) {
	dir := t.TempDir()
	serverCertFile, serverKeyFile := selfSignedCert(t, dir, "app.example.com")
	caCertFile, _, caCert, caKey := createTestCA(t, dir)
	clientCertFile, clientKeyFile := issueSignedCert(t, dir, "client", "client.example", caCert, caKey, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	backendAddr := startPlainEchoServer(t)
	cfg := config.SniProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: []config.SniRouteConfig{
			{
				SNI:          "app.example.com",
				Backend:      backendAddr,
				PlainBackend: true,
				TlsCert:      serverCertFile,
				TlsKey:       serverKeyFile,
				TlsClientCA:  caCertFile,
			},
		},
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	ln.Close()

	cfg.Listen = proxyAddr
	svc, err := startSniProxy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatalf("startSniProxy: %v", err)
	}
	t.Cleanup(func() { svc.close() })

	proxyCert, err := tls.LoadX509KeyPair(serverCertFile, serverKeyFile)
	if err != nil {
		t.Fatalf("load server cert: %v", err)
	}
	serverPool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(proxyCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse server cert: %v", err)
	}
	serverPool.AddCert(leaf)

	conn, err := tls.Dial("tcp", proxyAddr, &tls.Config{
		ServerName: "app.example.com",
		RootCAs:    serverPool,
	})
	if err != nil {
		t.Fatalf("unexpected dial error before I/O: %v", err)
	}
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, writeErr := conn.Write([]byte("probe"))
	buf := make([]byte, 1)
	_, readErr := conn.Read(buf)
	conn.Close()
	if writeErr == nil && readErr == nil {
		t.Fatal("expected connection failure without client certificate")
	}

	clientCert, err := tls.LoadX509KeyPair(clientCertFile, clientKeyFile)
	if err != nil {
		t.Fatalf("load client cert: %v", err)
	}
	conn, err = tls.Dial("tcp", proxyAddr, &tls.Config{
		ServerName:   "app.example.com",
		RootCAs:      serverPool,
		Certificates: []tls.Certificate{clientCert},
	})
	if err != nil {
		t.Fatalf("tls dial with client cert: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello-mtls")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	resp := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(resp) != string(msg) {
		t.Fatalf("echo mismatch: got %q want %q", resp, msg)
	}
}

func TestSniProxy_TLSBridgeUsesGeneratedServerCert(t *testing.T) {
	dir := t.TempDir()
	caCertFile, _, caCert, caKey := createTestCA(t, dir)
	clientCertFile, clientKeyFile := issueSignedCert(t, dir, "client", "client.example", caCert, caKey, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	backendCertFile, backendKeyFile := selfSignedCert(t, dir, "app.example.com")

	backendAddr := startTLSEchoServer(t, backendCertFile, backendKeyFile)
	cfg := config.SniProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: []config.SniRouteConfig{
			{
				SNI:         "app.example.com",
				Backend:     backendAddr,
				TLSBridge:   true,
				TlsClientCA: caCertFile,
			},
		},
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	ln.Close()

	cfg.Listen = proxyAddr
	svc, err := startSniProxy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatalf("startSniProxy: %v", err)
	}
	t.Cleanup(func() { svc.close() })

	if svc.routes[0].cert == nil {
		t.Fatal("expected generated server certificate for tls_bridge route")
	}
	if svc.routes[0].clientCA == nil {
		t.Fatal("expected client CA to be loaded for tls_bridge route")
	}

	conn, err := tls.Dial("tcp", proxyAddr, &tls.Config{
		ServerName:         "app.example.com",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("unexpected dial error before I/O: %v", err)
	}
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, writeErr := conn.Write([]byte("probe"))
	buf := make([]byte, 1)
	_, readErr := conn.Read(buf)
	conn.Close()
	if writeErr == nil && readErr == nil {
		t.Fatal("expected connection failure without client certificate")
	}

	clientCert, err := tls.LoadX509KeyPair(clientCertFile, clientKeyFile)
	if err != nil {
		t.Fatalf("load client cert: %v", err)
	}
	conn, err = tls.Dial("tcp", proxyAddr, &tls.Config{
		ServerName:         "app.example.com",
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{clientCert},
	})
	if err != nil {
		t.Fatalf("tls dial with client cert: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello-tls-bridge-generated-cert")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	resp := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(resp) != string(msg) {
		t.Fatalf("echo mismatch: got %q want %q", resp, msg)
	}
}

func TestSniProxy_TLSBridgeConflictsWithPlainBackend(t *testing.T) {
	backendAddr := startPlainEchoServer(t)
	cfg := config.SniProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: []config.SniRouteConfig{
			{SNI: "app.example.com", Backend: backendAddr, PlainBackend: true, TLSBridge: true},
		},
	}

	_, err := startSniProxy(t.Context(), cfg, nil)
	if err == nil {
		t.Fatal("expected route validation error")
	}
	if got, want := err.Error(), "sets both plain_backend and tls_bridge"; !strings.Contains(got, want) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSniProxy_TLSPassthroughIgnoresGlobalClientCA(t *testing.T) {
	dir := t.TempDir()
	serverCertFile, serverKeyFile := selfSignedCert(t, dir, "tls.example.com")
	caCertFile, _, _, _ := createTestCA(t, dir)
	backendAddr := startTLSEchoServer(t, serverCertFile, serverKeyFile)
	cfg := config.SniProxyConfig{
		Enabled:     true,
		Listen:      "127.0.0.1:0",
		TlsClientCA: caCertFile,
		Routes: []config.SniRouteConfig{
			{SNI: "tls.example.com", Backend: backendAddr},
		},
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	ln.Close()
	cfg.Listen = proxyAddr

	svc, err := startSniProxy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatalf("startSniProxy: %v", err)
	}
	t.Cleanup(func() { svc.close() })

	if got := svc.routes[0].TlsClientCA; got != caCertFile {
		t.Fatalf("expected resolved route to retain inherited client CA, got %q", got)
	}

	pool := x509.NewCertPool()
	certPEM, err := os.ReadFile(serverCertFile)
	if err != nil {
		t.Fatalf("read server cert: %v", err)
	}
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("append server cert")
	}

	conn, err := tls.Dial("tcp", proxyAddr, &tls.Config{
		ServerName: "tls.example.com",
		RootCAs:    pool,
	})
	if err != nil {
		t.Fatalf("tls dial without client cert should succeed for passthrough route: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello-passthrough-global-ca")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	resp := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(resp) != string(msg) {
		t.Fatalf("echo mismatch: got %q want %q", resp, msg)
	}
}

// TestSniProxy_TLSPassthrough verifies that an explicit route with
// plain_backend:false (default) forwards raw TLS bytes to a TLS backend.
func TestSniProxy_TLSPassthrough(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir, "tls.example.com")

	// TLS echo backend.
	backendAddr := startTLSEchoServer(t, certFile, keyFile)

	cfg := config.SniProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: []config.SniRouteConfig{
			{SNI: "tls.example.com", Backend: backendAddr, PlainBackend: false},
		},
	}
	ln, _ := net.Listen("tcp", cfg.Listen)
	proxyAddr := ln.Addr().String()
	ln.Close()
	cfg.Listen = proxyAddr

	svc, err := startSniProxy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatalf("startSniProxy: %v", err)
	}
	t.Cleanup(func() { svc.close() })

	// Client connects to proxy, proxy forwards raw TLS bytes to backend.
	proxyCert, _ := tls.LoadX509KeyPair(certFile, keyFile)
	rootPool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(proxyCert.Certificate[0])
	rootPool.AddCert(leaf)
	conn, err := tls.Dial("tcp", proxyAddr, &tls.Config{
		ServerName: "tls.example.com",
		RootCAs:    rootPool,
	})
	if err != nil {
		t.Fatalf("tls dial proxy: %v", err)
	}
	defer conn.Close()

	msg := []byte("passthrough-echo")
	conn.Write(msg)                                   //nolint:errcheck
	conn.SetDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("echo mismatch: got %q want %q", buf, msg)
	}
}

func TestSniProxy_RejectsConnectionWithoutMatchingRoute(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir, "matched.example.com")

	backendAddr := startTLSEchoServer(t, certFile, keyFile)
	cfg := config.SniProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: []config.SniRouteConfig{
			{SNI: "matched.example.com", Backend: backendAddr},
		},
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	ln.Close()
	cfg.Listen = proxyAddr

	svc, err := startSniProxy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatalf("startSniProxy: %v", err)
	}
	t.Cleanup(func() { svc.close() })

	rootPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(rootPEM) {
		t.Fatal("append root cert")
	}

	conn, err := tls.Dial("tcp", proxyAddr, &tls.Config{
		ServerName: "missing.example.com",
		RootCAs:    rootPool,
	})
	if err == nil {
		conn.Close()
		t.Fatal("expected TLS dial to fail when no route matches")
	}
}

// TestSniProxy_WildcardRoute verifies that "*.example.com" matches subdomains.
func TestSniProxy_WildcardRoute(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir, "sub.example.com")

	backendAddr := startPlainEchoServer(t)

	cfg := config.SniProxyConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Routes: []config.SniRouteConfig{
			{SNI: "*.example.com", Backend: backendAddr, PlainBackend: true, TlsCert: certFile, TlsKey: keyFile},
		},
	}
	ln, _ := net.Listen("tcp", cfg.Listen)
	proxyAddr := ln.Addr().String()
	ln.Close()
	cfg.Listen = proxyAddr

	svc, err := startSniProxy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatalf("startSniProxy: %v", err)
	}
	t.Cleanup(func() { svc.close() })

	proxyCert, _ := tls.LoadX509KeyPair(certFile, keyFile)
	rootPool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(proxyCert.Certificate[0])
	rootPool.AddCert(leaf)
	conn, err := tls.Dial("tcp", proxyAddr, &tls.Config{
		ServerName: "sub.example.com",
		RootCAs:    rootPool,
	})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	defer conn.Close()
	msg := []byte("wildcard-ok")
	conn.Write(msg)                                   //nolint:errcheck
	conn.SetDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("got %q want %q", buf, msg)
	}
}

// TestSniProxy_findRoute covers the route lookup logic directly.
func TestSniProxy_findRoute(t *testing.T) {
	svc := &sniProxyService{
		routes: []resolvedRoute{
			{SniRouteConfig: config.SniRouteConfig{SNI: "exact.com", Backend: ":1001"}},
			{SniRouteConfig: config.SniRouteConfig{SNI: "*.wildcard.com", Backend: ":1002"}},
		},
	}
	cases := []struct {
		sni  string
		want string
	}{
		{"exact.com", ":1001"},
		{"foo.wildcard.com", ":1002"},
		{"bar.wildcard.com", ":1002"},
		{"wildcard.com", ""}, // wildcard.com itself does not match *.wildcard.com
		{"other.com", ""},
	}
	for _, tc := range cases {
		r := svc.findRoute(tc.sni)
		if tc.want == "" {
			if r != nil {
				t.Errorf("findRoute(%q): want nil, got %+v", tc.sni, r)
			}
		} else {
			if r == nil || r.Backend != tc.want {
				t.Errorf("findRoute(%q): want backend %q, got %v", tc.sni, tc.want, r)
			}
		}
	}
}
