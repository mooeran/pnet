//go:build e2e

package service

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"pnet/config"
	"pnet/pki"
)

var e2eCertDir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "pnet-e2e-certs-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create E2E certificate directory: %v\n", err)
		os.Exit(1)
	}
	e2eCertDir = dir
	if err := generateE2ECerts(dir); err != nil {
		fmt.Fprintf(os.Stderr, "generate E2E certificates: %v\n", err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}

	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func generateE2ECerts(dir string) error {
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	groups := []string{"pnet-e2e"}
	if _, err := pki.GenerateCA(caCert, caKey, "center", groups, 7, -1); err != nil {
		return err
	}
	for _, peerName := range []string{"center", "node1", "node2"} {
		certFile := filepath.Join(dir, peerName+".crt")
		keyFile := filepath.Join(dir, peerName+".key")
		if _, err := pki.IssueNodeCert(keyFile, certFile, peerName, groups, caCert, caKey, 7, nil); err != nil {
			return fmt.Errorf("issue %s certificate: %w", peerName, err)
		}
	}
	return nil
}

func e2eCertPath(name string) string {
	return filepath.Join(e2eCertDir, name)
}

func configureE2ECerts(cfg *config.Config, peerName string) {
	cfg.P2P.CAFiles = []string{e2eCertPath("ca.crt")}
	cfg.P2P.NodeCertFile = e2eCertPath(peerName + ".crt")
	cfg.P2P.NodeKeyFile = e2eCertPath(peerName + ".key")
}
