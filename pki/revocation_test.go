package pki

import (
	"crypto/x509"
	"math/big"
	"path/filepath"
	"testing"
	"time"
)

type testCA struct {
	root, inter       *x509.Certificate
	rootKeyFile       string
	interCertFile     string
	interKeyFile      string
	rootCertFile      string
	roots             *x509.CertPool
	interKey, rootKey any
	interChain        []*x509.Certificate
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	dir := t.TempDir()
	ca := testCA{
		rootCertFile:  filepath.Join(dir, "root.crt"),
		rootKeyFile:   filepath.Join(dir, "root.key"),
		interCertFile: filepath.Join(dir, "inter.crt"),
		interKeyFile:  filepath.Join(dir, "inter.key"),
	}
	if _, err := GenerateCA(ca.rootCertFile, ca.rootKeyFile, "root", []string{"ops"}, 365, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateIntermediateCA(ca.interCertFile, ca.interKeyFile, "issuer", []string{"ops"}, ca.rootCertFile, ca.rootKeyFile, 365, 0); err != nil {
		t.Fatal(err)
	}
	roots, rootCerts, err := LoadCertPool([]string{ca.rootCertFile})
	if err != nil {
		t.Fatal(err)
	}
	ca.roots = roots
	ca.root = rootCerts[0]
	inter, err := LoadCertificateFile(ca.interCertFile)
	if err != nil {
		t.Fatal(err)
	}
	ca.inter = inter[0]
	ca.interChain = []*x509.Certificate{ca.inter}
	if ca.interKey, err = LoadPrivateKeyFile(ca.interKeyFile); err != nil {
		t.Fatal(err)
	}
	if ca.rootKey, err = LoadPrivateKeyFile(ca.rootKeyFile); err != nil {
		t.Fatal(err)
	}
	return ca
}

func issueTestLeaf(t *testing.T, ca testCA, name string, roles []string) (*x509.Certificate, string) {
	t.Helper()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "node.key")
	peerID, err := GenerateNodeKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := CreateCSR(keyFile, "attacker-chosen", []string{"admin"}, peerID, roles)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSRPEM(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := IssueLeafFromCSR(ca.inter, ca.interKey, csr, LeafRequest{PeerName: name, PeerID: peerID, Groups: []string{"ops"}, Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return cert, peerID
}

func TestIssueLeafFromCSRIgnoresRequestedIdentity(t *testing.T) {
	ca := newTestCA(t)
	cert, peerID := issueTestLeaf(t, ca, "node1", []string{"config-admin"})
	identity := ExtractIdentity(cert)
	if identity.PeerName != "node1" || identity.PeerID != peerID {
		t.Fatalf("identity = %+v", identity)
	}
	if len(identity.Roles) != 0 {
		t.Fatalf("roles from CSR must not be copied: %v", identity.Roles)
	}
	if len(identity.Groups) != 1 || identity.Groups[0] != "ops" {
		t.Fatalf("groups = %v", identity.Groups)
	}
	if _, err := VerifyCertificateChain([]*x509.Certificate{cert, ca.inter}, VerifyOptions{CAFiles: []string{ca.rootCertFile}}); err != nil {
		t.Fatalf("verify issued leaf: %v", err)
	}
}

func TestIssueLeafFromCSRRejectsWrongKey(t *testing.T) {
	ca := newTestCA(t)
	keyFile := filepath.Join(t.TempDir(), "node.key")
	if _, err := GenerateNodeKey(keyFile); err != nil {
		t.Fatal(err)
	}
	csrPEM, err := CreateCSR(keyFile, "node1", nil, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSRPEM(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := IssueLeafFromCSR(ca.inter, ca.interKey, csr, LeafRequest{PeerName: "node1", PeerID: "12D3KooWother", Validity: time.Hour}); err == nil {
		t.Fatal("expected peerid mismatch error")
	}
}

func TestCRLSetRevocationAndOrdering(t *testing.T) {
	ca := newTestCA(t)
	cert, _ := issueTestLeaf(t, ca, "node1", nil)
	set := NewCRLSet()
	now := time.Now()

	first, err := CreateCRLDER(ca.inter, ca.interKey, nil, big.NewInt(1), now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if updated, err := set.Add(first, ca.interChain, ca.roots); err != nil || !updated {
		t.Fatalf("add first crl: updated=%v err=%v", updated, err)
	}
	if set.IsRevoked(cert) {
		t.Fatal("cert must not be revoked by empty CRL")
	}

	second, err := CreateCRLDER(ca.inter, ca.interKey, []RevokedSerial{{Serial: cert.SerialNumber.String(), RevokedAt: now}}, big.NewInt(2), now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if updated, err := set.Add(second, ca.interChain, ca.roots); err != nil || !updated {
		t.Fatalf("add second crl: updated=%v err=%v", updated, err)
	}
	if !set.IsRevoked(cert) || !set.IsSerialRevoked(cert.SerialNumber.String()) {
		t.Fatal("cert must be revoked")
	}
	// An older CRL must not roll back the revocation.
	if updated, err := set.Add(first, ca.interChain, ca.roots); err != nil || updated {
		t.Fatalf("stale crl: updated=%v err=%v", updated, err)
	}
	if !set.IsRevoked(cert) {
		t.Fatal("stale CRL rolled back revocation")
	}
	// A later timestamp cannot reuse a number to remove a revocation.
	reused, err := CreateCRLDER(ca.inter, ca.interKey, nil, big.NewInt(2), now.Add(time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if updated, err := set.Add(reused, ca.interChain, ca.roots); err != nil || updated {
		t.Fatalf("reused number: updated=%v err=%v", updated, err)
	}
	if !set.IsRevoked(cert) {
		t.Fatal("reused CRL number rolled back revocation")
	}
	if _, err := VerifyCertificateChain([]*x509.Certificate{cert, ca.inter}, VerifyOptions{CAFiles: []string{ca.rootCertFile}, Revocations: set}); err == nil {
		t.Fatal("verify must fail for revoked cert")
	}
	entries := set.Entries()
	if len(entries) != 1 || entries[0].Number.Int64() != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCRLSetRejectsUntrustedIssuer(t *testing.T) {
	ca := newTestCA(t)
	other := newTestCA(t)
	now := time.Now()
	der, err := CreateCRLDER(other.inter, other.interKey, nil, big.NewInt(1), now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCRLSet().Add(der, other.interChain, ca.roots); err == nil {
		t.Fatal("expected untrusted issuer error")
	}
	// Correct chain, but CRL signed by a different key than the claimed issuer.
	if _, err := NewCRLSet().Add(der, ca.interChain, ca.roots); err == nil {
		t.Fatal("expected issuer mismatch error")
	}
}

func TestCRLBundleRoundTrip(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	der, err := CreateCRLDER(ca.root, ca.rootKey, nil, big.NewInt(7), now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	gotDER, chain, err := DecodeCRLBundle(EncodeCRLBundle(der, [][]byte{ca.root.Raw}))
	if err != nil {
		t.Fatal(err)
	}
	set := NewCRLSet()
	if _, err := set.Add(gotDER, chain, ca.roots); err != nil {
		t.Fatalf("root-signed crl: %v", err)
	}
	if _, err := CRLCacheFileName(der); err != nil {
		t.Fatal(err)
	}
}
