package enroll

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pnet/pki"
)

func signedTestBundle(t *testing.T, leafCN, authName, renameFrom, renameSerial string) (*Bundle, string, string, []string, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	rootCert, rootKey := filepath.Join(dir, "root.crt"), filepath.Join(dir, "root.key")
	if _, err := pki.GenerateCA(rootCert, rootKey, "root", nil, 365, 0); err != nil {
		t.Fatal(err)
	}
	nodeKey := filepath.Join(dir, "node.key")
	peerID, err := pki.GenerateNodeKey(nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := pki.CreateCSR(nodeKey, leafCN, nil, peerID, nil)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.ParseCSRPEM(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := pki.LoadCertificateFile(rootCert)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := pki.LoadPrivateKeyFile(rootKey)
	if err != nil {
		t.Fatal(err)
	}
	priv := issuerKey.(ed25519.PrivateKey)
	leaf, err := pki.IssueLeafFromCSR(issuer[0], issuerKey, csr, pki.LeafRequest{
		PeerName: leafCN, PeerID: peerID, Groups: []string{"ops"}, Validity: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	serial := leaf.SerialNumber.String()
	bundle := &Bundle{
		PeerName: authName, PeerID: peerID, Groups: []string{"ops"}, NotAfter: leaf.NotAfter,
		CertPEM: string(pki.EncodeCertsPEM(leaf, issuer[0])), CAFiles: []string{mustReadString(rootCert)},
		ServerPeerName: "center", RenameFromPeerName: renameFrom, RenameFromSerial: renameSerial,
	}
	if err := signBundleInTest(bundle, priv); err != nil {
		t.Fatal(err)
	}
	return bundle, peerID, serial, []string{rootCert}, priv
}

func tamperLeafCN(t *testing.T, caFiles []string, issuerKey ed25519.PrivateKey, certPEM, newCN string) string {
	t.Helper()
	leaves, err := pki.ParseCertificates([]byte(certPEM))
	if err != nil || len(leaves) == 0 {
		t.Fatal(err)
	}
	leaf := leaves[0]
	issuer, err := pki.LoadCertificateFile(caFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	ext := pki.ExtractIdentity(leaf)
	tpl := &x509.Certificate{
		SerialNumber: leaf.SerialNumber,
		Subject: pkix.Name{
			CommonName:   newCN,
			Organization: leaf.Subject.Organization,
		},
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
		KeyUsage: leaf.KeyUsage, ExtKeyUsage: leaf.ExtKeyUsage,
		ExtraExtensions: []pkix.Extension{
			{Id: pki.OIDPeerName, Value: []byte(ext.PeerName)},
			{Id: pki.OIDPeerID, Value: []byte(ext.PeerID)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, issuer[0], leaf.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pki.EncodeCertsPEM(mustParseCert(der), issuer[0]))
}

func mustParseCert(der []byte) *x509.Certificate {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return c
}

func signBundleInTest(b *Bundle, priv ed25519.PrivateKey) error {
	payload, err := bundlePayload(b)
	if err != nil {
		return err
	}
	sig, err := signBytes(priv, payload)
	if err != nil {
		return err
	}
	b.Signature = sig
	return nil
}

func mustReadString(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func testRoots(t *testing.T, caFiles []string) []*x509.Certificate {
	t.Helper()
	_, roots, err := pki.LoadCertPool(caFiles)
	if err != nil {
		t.Fatal(err)
	}
	return roots
}

func TestCheckRenewLeafNegativeCases(t *testing.T) {
	localOld := "local-old"
	verifyOpts := func(ca []string) pki.VerifyOptions { return pki.VerifyOptions{CAFiles: ca} }

	// Split A: auth/old metadata vs new leaf CN.
	bA, peerID, serial, ca, priv := signedTestBundle(t, "new-name", "old-name", "old-name", "")
	bA.RenameFromSerial = serial
	_ = signBundleInTest(bA, priv)
	if err := verifyBundleSignature(bA, testRoots(t, ca)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CheckRenewLeafBeforeInstall(bA, localOld, serial, peerID, verifyOpts(ca)); err == nil {
		t.Fatal("split A accepted")
	}

	// Split C: leaf still old, signed target is new without valid rename binding.
	bC, peerID2, serial2, ca2, _ := signedTestBundle(t, localOld, "new-name", "", "")
	if _, _, err := CheckRenewLeafBeforeInstall(bC, localOld, serial2, peerID2, verifyOpts(ca2)); err == nil {
		t.Fatal("split C accepted")
	}

	// Split B: extension/payload agree on new name but Subject CN differs.
	bB, peerIDB, serialB, caB, privB := signedTestBundle(t, "new-name", "new-name", localOld, "")
	bB.RenameFromSerial = serialB
	bB.CertPEM = tamperLeafCN(t, caB, privB, bB.CertPEM, "wrong-subject-cn")
	_ = signBundleInTest(bB, privB)
	if _, _, err := CheckRenewLeafBeforeInstall(bB, localOld, serialB, peerIDB, verifyOpts(caB)); err == nil {
		t.Fatal("split B accepted")
	}

	// Authorized rename.
	bOK, peerID3, serial3, ca3, priv3 := signedTestBundle(t, "new-name", "new-name", localOld, "")
	bOK.RenameFromSerial = serial3
	_ = signBundleInTest(bOK, priv3)
	if _, _, err := CheckRenewLeafBeforeInstall(bOK, localOld, serial3, peerID3, verifyOpts(ca3)); err != nil {
		t.Fatalf("authorized rename: %v", err)
	}

	// Ordinary (group-change style): same peername, no rename_* transport fields.
	bG, peerID4, serial4, ca4, _ := signedTestBundle(t, localOld, localOld, "", "")
	if _, _, err := CheckRenewLeafBeforeInstall(bG, localOld, serial4, peerID4, verifyOpts(ca4)); err != nil {
		t.Fatalf("ordinary renew: %v", err)
	}
	payload, _ := bundlePayload(bG)
	if strings.Contains(string(payload), "rename_from") {
		t.Fatal("ordinary signed payload includes rename keys")
	}
}
