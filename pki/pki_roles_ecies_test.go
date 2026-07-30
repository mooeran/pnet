package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"strings"
	"testing"
)

// ---------- OIDNodeRole / Identity.Roles / HasRole ----------

func TestExtractIdentityRoles(t *testing.T) {
	// Issue a cert with two roles and verify ExtractIdentity parses them.
	caDir := t.TempDir()
	caKey := caDir + "/ca.key"
	caCert := caDir + "/ca.crt"
	if _, err := GenerateCA(caCert, caKey, "test-ca", nil, 1, -1); err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	nodeKey := caDir + "/node.key"
	nodeCert := caDir + "/node.crt"
	roles := []string{"policy-admin", "config-admin"}
	peerID, err := IssueNodeCert(nodeKey, nodeCert, "alice", []string{"ops"}, caCert, caKey, 1, roles)
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}
	if peerID == "" {
		t.Fatal("expected non-empty peerID")
	}

	certs, err := LoadCertificateFile(nodeCert)
	if err != nil {
		t.Fatalf("LoadCertificateFile: %v", err)
	}
	id := ExtractIdentity(certs[0])

	if id.PeerName != "alice" {
		t.Errorf("PeerName = %q, want %q", id.PeerName, "alice")
	}
	if len(id.Roles) != 2 {
		t.Fatalf("Roles = %v, want 2 entries", id.Roles)
	}
	if !id.HasRole("policy-admin") {
		t.Error("HasRole(policy-admin) = false, want true")
	}
	if !id.HasRole("config-admin") {
		t.Error("HasRole(config-admin) = false, want true")
	}
	if id.HasRole("nonexistent") {
		t.Error("HasRole(nonexistent) = true, want false")
	}
}

func TestExtractIdentityNoRoles(t *testing.T) {
	// Cert without roles should have nil Roles and HasRole always false.
	caDir := t.TempDir()
	caKey := caDir + "/ca.key"
	caCert := caDir + "/ca.crt"
	if _, err := GenerateCA(caCert, caKey, "test-ca", nil, 1, -1); err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	nodeKey := caDir + "/node.key"
	nodeCert := caDir + "/node.crt"
	if _, err := IssueNodeCert(nodeKey, nodeCert, "bob", nil, caCert, caKey, 1, nil); err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}
	certs, err := LoadCertificateFile(nodeCert)
	if err != nil {
		t.Fatalf("LoadCertificateFile: %v", err)
	}
	id := ExtractIdentity(certs[0])
	if len(id.Roles) != 0 {
		t.Errorf("Roles = %v, want nil/empty", id.Roles)
	}
	if id.HasRole("policy-admin") {
		t.Error("HasRole should be false when no roles present")
	}
}

func TestIssueNodeCertReusesExistingPrivateKey(t *testing.T) {
	caDir := t.TempDir()
	caKey := caDir + "/ca.key"
	caCert := caDir + "/ca.crt"
	if _, err := GenerateCA(caCert, caKey, "test-ca", nil, 1, -1); err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	nodeKey := caDir + "/node.key"
	nodeCert := caDir + "/node.crt"
	peerID1, err := IssueNodeCert(nodeKey, nodeCert, "alice", []string{"ops"}, caCert, caKey, 1, nil)
	if err != nil {
		t.Fatalf("first IssueNodeCert: %v", err)
	}
	keyBefore, err := os.ReadFile(nodeKey)
	if err != nil {
		t.Fatalf("ReadFile before reissue: %v", err)
	}

	peerID2, err := IssueNodeCert(nodeKey, nodeCert, "alice", []string{"ops"}, caCert, caKey, 1, []string{"policy-admin"})
	if err != nil {
		t.Fatalf("second IssueNodeCert: %v", err)
	}
	keyAfter, err := os.ReadFile(nodeKey)
	if err != nil {
		t.Fatalf("ReadFile after reissue: %v", err)
	}

	if peerID1 != peerID2 {
		t.Fatalf("peerID changed after reissue: before=%s after=%s", peerID1, peerID2)
	}
	if string(keyBefore) != string(keyAfter) {
		t.Fatal("private key was overwritten during reissue")
	}

	certs, err := LoadCertificateFile(nodeCert)
	if err != nil {
		t.Fatalf("LoadCertificateFile: %v", err)
	}
	id := ExtractIdentity(certs[0])
	if id.PeerID != peerID1 {
		t.Fatalf("cert peerID = %q, want %q", id.PeerID, peerID1)
	}
	if !id.HasRole("policy-admin") {
		t.Fatal("reissued cert did not pick up new role while reusing key")
	}
}

// ---------- ECIES ----------

func TestECIESRoundtrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	_ = pub
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}

	_, x25519Pub, err := DeriveX25519FromEd25519(priv)
	if err != nil {
		t.Fatalf("DeriveX25519FromEd25519: %v", err)
	}

	plaintext := []byte("hello gossip world")
	blob, err := ECIESEncrypt(x25519Pub[:], plaintext)
	if err != nil {
		t.Fatalf("ECIESEncrypt: %v", err)
	}

	got, err := ECIESDecrypt(priv, blob)
	if err != nil {
		t.Fatalf("ECIESDecrypt: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Errorf("decrypted %q, want %q", got, plaintext)
	}
}

func TestECIESWrongKey(t *testing.T) {
	_, pub1, err := DeriveX25519FromEd25519(mustEd25519Key(t))
	if err != nil {
		t.Fatalf("derive x25519: %v", err)
	}
	otherPriv := mustEd25519Key(t)

	blob, err := ECIESEncrypt(pub1[:], []byte("secret"))
	if err != nil {
		t.Fatalf("ECIESEncrypt: %v", err)
	}

	_, err = ECIESDecrypt(otherPriv, blob)
	if err == nil {
		t.Error("ECIESDecrypt with wrong key should fail")
	}
}

func TestECIESTamperedBlob(t *testing.T) {
	priv := mustEd25519Key(t)
	_, x25519Pub, _ := DeriveX25519FromEd25519(priv)
	blob, _ := ECIESEncrypt(x25519Pub[:], []byte("data"))

	// Flip a byte in the ciphertext.
	blob[len(blob)-1] ^= 0xff

	_, err := ECIESDecrypt(priv, blob)
	if err == nil {
		t.Error("ECIESDecrypt with tampered blob should fail")
	}
}

func TestDeriveX25519Deterministic(t *testing.T) {
	priv := mustEd25519Key(t)
	priv1, pub1, err := DeriveX25519FromEd25519(priv)
	if err != nil {
		t.Fatalf("first derive: %v", err)
	}
	priv2, pub2, err := DeriveX25519FromEd25519(priv)
	if err != nil {
		t.Fatalf("second derive: %v", err)
	}
	if priv1 != priv2 || pub1 != pub2 {
		t.Error("DeriveX25519FromEd25519 is not deterministic")
	}
}

// TestParseRolesViaCreateCSR verifies that roles encoded in a CSR survive the
// sign → load → ExtractIdentity round-trip.
func TestParseRolesViaCreateCSR(t *testing.T) {
	caDir := t.TempDir()
	caKey := caDir + "/ca.key"
	caCert := caDir + "/ca.crt"
	if _, err := GenerateCA(caCert, caKey, "ca", nil, 1, -1); err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	nodeKey := caDir + "/node.key"
	nodeCert := caDir + "/node.crt"
	peerID, err := GenerateNodeKey(nodeKey)
	if err != nil {
		t.Fatalf("GenerateNodeKey: %v", err)
	}

	csrPEM, err := CreateCSR(nodeKey, "carol", nil, peerID, []string{"policy-admin"})
	if err != nil {
		t.Fatalf("CreateCSR: %v", err)
	}
	if err := signCSRPEM(caCert, caKey, csrPEM, nodeCert, 1); err != nil {
		t.Fatalf("signCSRPEM: %v", err)
	}
	certs, err := LoadCertificateFile(nodeCert)
	if err != nil {
		t.Fatalf("LoadCertificateFile: %v", err)
	}
	id := ExtractIdentity(certs[0])
	if !id.HasRole("policy-admin") {
		t.Errorf("HasRole(policy-admin) false; Roles=%v", id.Roles)
	}
}

// ---------- helpers ----------

func mustEd25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return priv
}

// Ensure the OIDNodeRole OID string has the expected suffix so that the
// numeric arc is visible and auditable.
func TestOIDNodeRoleValue(t *testing.T) {
	s := OIDNodeRole.String()
	if !strings.HasSuffix(s, ".59685.1.3") {
		t.Errorf("OIDNodeRole = %q, expected suffix .59685.1.3", s)
	}
}
