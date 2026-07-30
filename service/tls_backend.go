package service

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strings"

	"pnet/config"
)

func loadRootCAsFromPEMFile(certPath string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no certificates found in %s", certPath)
	}
	return pool, nil
}

func reverseBackendTLSConfig(routeCfg config.ReverseRouteConfig) (*tls.Config, error) {
	hasCert := strings.TrimSpace(routeCfg.TlsCert) != ""
	if routeCfg.TLSInsecureSkipVerify && hasCert {
		return nil, fmt.Errorf("reverse proxy route %s: tls_insecure_skip_verify and tls_cert are mutually exclusive", routeCfg.Path)
	}
	if !routeCfg.TLSBackend {
		if routeCfg.TLSInsecureSkipVerify || hasCert {
			return nil, fmt.Errorf("reverse proxy route %s: tls_cert/tls_insecure_skip_verify require tls_backend", routeCfg.Path)
		}
		return nil, nil
	}

	tlsCfg := &tls.Config{}
	if routeCfg.TLSInsecureSkipVerify {
		tlsCfg.InsecureSkipVerify = true
		return tlsCfg, nil
	}
	if hasCert {
		pool, err := loadRootCAsFromPEMFile(routeCfg.TlsCert)
		if err != nil {
			return nil, fmt.Errorf("reverse proxy route %s: load tls_cert: %w", routeCfg.Path, err)
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}

func reverseTLSserverName(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}
