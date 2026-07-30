//go:build e2e

package service

import (
	"context"
	"testing"
	"time"

	"pnet/config"
	"pnet/pki"
)

// TestPolicyDenyPeerNameAtRegistration verifies that a center with a
// policy.denied_peernames entry rejects the matching peer's registration request.
func TestPolicyDenyPeerNameAtRegistration(t *testing.T) {
	root := projectRoot(t)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Center – denies "node1" by name
	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("center.crt"),
			NodeKeyFile:  e2eCertPath("center.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46801"},
			Policy: config.PolicyConfig{
				DeniedPeerNames: []string{"node1"},
			},
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()
	center.mustStart(t, ctx)

	// Node1 – should be denied
	node1Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:    addrInfoToStrings(center.libp2pHost),
			CAFiles:      []string{e2eCertPath("ca.crt")},
			NodeCertFile: e2eCertPath("node1.crt"),
			NodeKeyFile:  e2eCertPath("node1.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46802"},
		},
	}
	node1 := buildNodeHandle(t, node1Cfg, root)
	defer node1.close()

	err := node1.startExpectError(ctx)
	if err == nil {
		t.Fatal("expected node1 registration to be denied, got nil error")
	}
	t.Logf("policy deny correctly rejected node1: %v", err)
}

// TestCRLRevocationBlocksConnection verifies that a center whose biztls
// transport has a CRL containing node1's serial rejects node1's connection
// at TLS handshake time, preventing registration.
func TestCRLRevocationBlocksConnection(t *testing.T) {
	root := projectRoot(t)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Load node1's cert to extract its serial number.
	node1CertPath := e2eCertPath("node1.crt")
	node1CAPath := e2eCertPath("ca.crt")
	node1CAKeyPath := e2eCertPath("ca.key")

	node1Certs, err := pki.LoadCertificateFile(node1CertPath)
	if err != nil {
		t.Fatalf("load node1 cert: %v", err)
	}
	node1Serial := node1Certs[0].SerialNumber.String() // decimal string
	t.Logf("node1 serial (decimal): %s", node1Serial)

	// Generate a CRL revoking node1's serial to a temp file.
	crlDir := t.TempDir()
	crlPath := crlDir + "/node1-revoked.crl"
	if err := pki.GenerateCRL(
		node1CAPath,
		node1CAKeyPath,
		crlPath,
		[]string{node1Serial},
		time.Now().Add(24*time.Hour),
	); err != nil {
		t.Fatalf("generate CRL: %v", err)
	}
	t.Logf("CRL written to %s", crlPath)

	// Center – configured with the CRL (absolute path, no need to expand)
	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{node1CAPath},
			NodeCertFile: node1CAPath, // center uses CA cert
			NodeKeyFile:  node1CAKeyPath,
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46811"},
			Policy: config.PolicyConfig{
				CRLFiles: []string{crlPath},
			},
		},
	}
	center := buildNodeHandle(t, centerCfg, root)
	defer center.close()
	center.mustStart(t, ctx)

	// Node1 – revoked cert; its TLS connection to center should be rejected.
	node1Cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:    addrInfoToStrings(center.libp2pHost),
			CAFiles:      []string{node1CAPath},
			NodeCertFile: node1CertPath,
			NodeKeyFile:  e2eCertPath("node1.key"),
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/46812"},
		},
	}
	node1 := buildNodeHandle(t, node1Cfg, root)
	defer node1.close()

	err = node1.startExpectError(ctx)
	if err == nil {
		t.Fatal("expected node1 connection to be rejected (CRL), got nil error")
	}
	// The error can be a TLS handshake failure (certificate revoked) or a
	// stream/protocol error.  Just verify it is non-nil.
	t.Logf("CRL revocation correctly blocked node1: %v", err)
}
