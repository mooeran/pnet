package service

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pnet/pki"
)

func TestCertPEMRevokedStopsIssuerWalkAtTrustAnchor(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()

	legacyKey := filepath.Join(dir, "legacy.key")
	legacyCert := filepath.Join(dir, "legacy.crt")
	anchorKey := filepath.Join(dir, "anchor.key")
	anchorCert := filepath.Join(dir, "anchor.crt")
	interKey := filepath.Join(dir, "inter.key")
	nodeKey := filepath.Join(dir, "leaf.key")

	if _, err := pki.GenerateCA(legacyCert, legacyKey, "legacy-root", nil, 365, -1); err != nil {
		t.Fatal(err)
	}
	legacyCerts, err := pki.LoadCertificateFile(legacyCert)
	if err != nil || len(legacyCerts) == 0 {
		t.Fatal(err)
	}
	legacyPriv, err := pki.LoadPrivateKeyFile(legacyKey)
	if err != nil {
		t.Fatal(err)
	}
	legacy := legacyCerts[0]
	legacyTpl := &x509.Certificate{
		SerialNumber:          legacy.SerialNumber,
		Subject:               legacy.Subject,
		NotBefore:             now.Add(-800 * 24 * time.Hour),
		NotAfter:              now.Add(-400 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	legacyDER, err := x509.CreateCertificate(rand.Reader, legacyTpl, legacyTpl, legacy.PublicKey, legacyPriv)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err = x509.ParseCertificate(legacyDER)
	if err != nil {
		t.Fatal(err)
	}

	anchorSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	anchorTpl := &x509.Certificate{
		SerialNumber:          anchorSerial,
		Subject:               pkix.Name{CommonName: "anchor-ca"},
		NotBefore:             now.Add(-120 * 24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	_, anchorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	anchorDER, err := x509.CreateCertificate(rand.Reader, anchorTpl, legacy, anchorPriv.Public(), legacyPriv)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := x509.ParseCertificate(anchorDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchorCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: anchorDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	anchorKeyDER, err := x509.MarshalPKCS8PrivateKey(anchorPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchorKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: anchorKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	_, interPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	interSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	interTpl := &x509.Certificate{
		SerialNumber:          interSerial,
		Subject:               pkix.Name{CommonName: "issuer"},
		NotBefore:             anchor.NotBefore.Add(time.Hour),
		NotAfter:              anchor.NotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTpl, anchor, interPriv.Public(), anchorPriv)
	if err != nil {
		t.Fatal(err)
	}
	inter, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatal(err)
	}
	interKeyDER, err := x509.MarshalPKCS8PrivateKey(interPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(interKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: interKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := pki.GenerateNodeKey(nodeKey); err != nil {
		t.Fatal(err)
	}
	peerID, err := pki.PeerIDFromPrivateKeyFile(nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := pki.CreateCSR(nodeKey, "split-peer", nil, peerID, nil)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.ParseCSRPEM(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	leafSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	leafTpl := &x509.Certificate{
		SerialNumber: leafSerial,
		Subject:      csr.Subject,
		NotBefore:    legacy.NotBefore.Add(48 * time.Hour),
		NotAfter:     inter.NotBefore.Add(time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, inter, csr.PublicKey, interPriv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	if !now.After(leaf.NotAfter) {
		t.Fatal("test leaf must be expired at check time")
	}
	if overlapStart := certValidityOverlapStart(leaf, legacy); !overlapStart.Before(certValidityOverlapEnd(leaf, legacy)) {
		t.Fatal("leaf must share early validity with the legacy certificate carried in PEM")
	}
	if overlapStart := certValidityOverlapStart(leaf, inter); !overlapStart.Before(certValidityOverlapEnd(leaf, inter)) {
		t.Fatal("leaf must overlap signing intermediate for chain verify")
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER})...)
	certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: anchorDER})...)
	certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: legacyDER})...)

	roots, _, err := pki.LoadCertPool([]string{anchorCert})
	if err != nil {
		t.Fatal(err)
	}
	der, err := pki.CreateCRLDER(
		inter, interPriv,
		[]pki.RevokedSerial{{Serial: leaf.SerialNumber.String(), RevokedAt: now}},
		new(big.Int).SetInt64(1), now, now.Add(time.Hour),
	)
	if err != nil {
		t.Fatal(err)
	}
	set := pki.NewCRLSet()
	if _, err := set.Add(der, []*x509.Certificate{inter, anchor}, roots); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(anchor)
	gm := &memberSyncManager{
		caPool:  pool,
		runtime: &nodeRuntime{caFiles: []string{anchorCert}, revocations: set},
	}
	if !gm.certPEMRevoked(certPEM) {
		t.Fatal("revoked expired leaf must stay revoked when PEM carries a longer path past the trust anchor")
	}
}
