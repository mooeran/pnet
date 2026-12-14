package enroll

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"pnet/pki"
)

func joinNode(t *testing.T, env *testEnv, name string) (dir string, peerID string, certPEM []byte, signer crypto.Signer) {
	t.Helper()
	plain, _, err := env.srv.CreateAuthKey([]string{"ops"}, false, time.Hour, "rename")
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	res := waitJoin(t, startJoin(t, env.token(t, plain), dir, name))
	peerID = res.PeerID
	certPEM, err = os.ReadFile(filepath.Join(dir, "node.crt"))
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := pki.LoadPrivateKeyFile(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	return dir, peerID, certPEM, rawKey.(crypto.Signer)
}

func renewReq(t *testing.T, dir string, peerName string, peerID string, signer crypto.Signer, certPEM []byte) RenewRequest {
	t.Helper()
	return renewReqAt(t, dir, peerName, peerID, signer, certPEM, time.Now())
}

func renewReqAt(t *testing.T, dir string, peerName string, peerID string, signer crypto.Signer, certPEM []byte, at time.Time) RenewRequest {
	t.Helper()
	csr, err := pki.CreateCSR(filepath.Join(dir, "node.key"), peerName, nil, peerID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req, err := SignRenewRequest(signer, certPEM, csr, "center", at)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestRenamePeerHappyPath(t *testing.T) {
	env := newTestEnv(t)
	_, peerID, certPEM, _ := joinNode(t, env, "old-a")
	leaf, _ := pki.ParseCertificates(certPEM)
	serial := leaf[0].SerialNumber.String()

	updated, err := env.srv.RenamePeer("old-a", "new-a")
	if err != nil {
		t.Fatal(err)
	}
	if updated.PeerName != "new-a" || updated.PeerID != peerID {
		t.Fatalf("record = %+v", updated)
	}
	env.srv.mu.Lock()
	if env.srv.state.Nodes["old-a"] != nil || env.srv.state.Nodes["new-a"] == nil {
		t.Fatal("state keys not migrated")
	}
	rec := env.srv.state.Nodes["new-a"]
	if !rec.hasRenameSupersededSerial(serial) {
		t.Fatalf("RenameSupersededSerials = %v", rec.RenameSupersededSerials)
	}
	env.srv.mu.Unlock()
	revokedList, _ := env.srv.Revocations()
	foundRename := false
	for _, r := range revokedList {
		if r.Serial == serial && r.Reason == crlReasonPeerNameRename {
			foundRename = true
		}
	}
	if !foundRename {
		t.Fatalf("CRL missing peername-rename for %s: %+v", serial, revokedList)
	}
}

func TestRenamePeerHappyPathRenew(t *testing.T) {
	env := newTestEnv(t)
	dir, peerID, certPEM, signer := joinNode(t, env, "old-b")
	if _, err := env.srv.RenamePeer("old-b", "new-b"); err != nil {
		t.Fatal(err)
	}
	client := NewRenewClient(env.addr, "center", []*x509.Certificate{env.root}, false)
	bundle, err := client.RenewCheck(context.Background(), renewReq(t, dir, "old-b", peerID, signer, certPEM))
	if err != nil || bundle == nil {
		t.Fatalf("renew after rename: %v bundle=%v", err, bundle)
	}
	if bundle.RenameFromPeerName != "old-b" || bundle.PeerName != "new-b" {
		t.Fatalf("bundle rename fields = %+v", bundle)
	}
	leaf, err := pki.ParseCertificates([]byte(bundle.CertPEM))
	if err != nil {
		t.Fatal(err)
	}
	if leaf[0].Subject.CommonName != "new-b" {
		t.Fatalf("leaf CN = %q", leaf[0].Subject.CommonName)
	}
	id := pki.ExtractIdentity(leaf[0])
	if id.PeerName != "new-b" || id.PeerID != peerID {
		t.Fatalf("identity = %+v", id)
	}
	payload, err := bundlePayload(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), "rename_from_peername") {
		t.Fatalf("signed payload missing rename keys: %s", payload)
	}
}

func TestSetGroupsRenameLateRenewS1(t *testing.T) {
	env := newTestEnv(t)
	dir, peerID, certPEM, signer := joinNode(t, env, "combo")
	leaf1, _ := pki.ParseCertificates(certPEM)
	s1 := leaf1[0].SerialNumber.String()
	if _, err := env.srv.UpdateGroups("combo", []string{"ci"}); err != nil {
		t.Fatal(err)
	}
	env.srv.mu.Lock()
	rec := env.srv.state.Nodes["combo"]
	if len(rec.Certs) != 0 || !rec.hasSupersededSerial(s1) {
		t.Fatalf("after set-groups: certs=%v superseded=%v", rec.Certs, rec.SupersededCerts)
	}
	env.srv.mu.Unlock()
	revoked, _ := env.srv.Revocations()
	if len(revoked) != 1 || revoked[0].Reason != "group-change" {
		t.Fatalf("revoked = %+v", revoked)
	}
	if _, err := env.srv.RenamePeer("combo", "combo-new"); err != nil {
		t.Fatal(err)
	}
	env.srv.mu.Lock()
	rec = env.srv.state.Nodes["combo-new"]
	if !rec.hasRenameSupersededSerial(s1) {
		t.Fatal("S1 not in RenameSupersededSerials")
	}
	env.srv.mu.Unlock()
	revoked, _ = env.srv.Revocations()
	if revoked[0].Reason != "group-change" {
		t.Fatalf("S1 CRL reason changed: %+v", revoked)
	}
	client := NewRenewClient(env.addr, "center", []*x509.Certificate{env.root}, false)
	bundle, err := client.RenewCheck(context.Background(), renewReq(t, dir, "combo", peerID, signer, certPEM))
	if err != nil || bundle == nil {
		t.Fatal(err)
	}
	leaf2, _ := pki.ParseCertificates([]byte(bundle.CertPEM))
	if leaf2[0].Subject.CommonName != "combo-new" || pki.ExtractIdentity(leaf2[0]).PeerID != peerID {
		t.Fatalf("renewed leaf wrong: cn=%s id=%+v", leaf2[0].Subject.CommonName, pki.ExtractIdentity(leaf2[0]))
	}
	if len(pki.ExtractIdentity(leaf2[0]).Groups) != 1 || pki.ExtractIdentity(leaf2[0]).Groups[0] != "ci" {
		t.Fatalf("groups = %v", pki.ExtractIdentity(leaf2[0]).Groups)
	}
}

func TestRenamePeerNodeCRLConflict(t *testing.T) {
	env := newTestEnv(t)
	_, _, certPEM, _ := joinNode(t, env, "node-crl-r")
	leaf, _ := pki.ParseCertificates(certPEM)
	now := time.Now()
	env.srv.mu.Lock()
	env.srv.appendRevokedUniqueLocked(RevokedEntry{
		Serial: leaf[0].SerialNumber.String(), PeerName: "node-crl-r",
		RevokedAt: now, NotAfter: leaf[0].NotAfter,
	})
	env.srv.mu.Unlock()
	if _, err := env.srv.RenamePeer("node-crl-r", "node-crl-r2"); !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v", err)
	}
	env.srv.mu.Lock()
	defer env.srv.mu.Unlock()
	if env.srv.state.Nodes["node-crl-r"] == nil {
		t.Fatal("source record missing")
	}
	if len(env.srv.state.Nodes["node-crl-r"].RenameSupersededSerials) != 0 {
		t.Fatal("RenameSupersededSerials mutated")
	}
}

func TestRenewCNChangeWithoutRenameAuth403(t *testing.T) {
	env := newTestEnv(t)
	dir, peerID, certPEM, signer := joinNode(t, env, "nostate")
	if _, err := env.srv.RenamePeer("nostate", "nostate2"); err != nil {
		t.Fatal(err)
	}
	// Simulate serial only in SupersededCerts via group-change without RenameSupersededSerials.
	env.srv.mu.Lock()
	leaf, _ := pki.ParseCertificates(certPEM)
	s := leaf[0].SerialNumber.String()
	rec := env.srv.state.Nodes["nostate2"]
	rec.RenameSupersededSerials = nil
	rec.Certs = nil
	rec.SupersededCerts = []IssuedCert{{Serial: s, IssuedAt: time.Now(), NotAfter: leaf[0].NotAfter}}
	env.srv.mu.Unlock()

	client := NewRenewClient(env.addr, "center", []*x509.Certificate{env.root}, false)
	_, err := client.Renew(context.Background(), renewReq(t, dir, "nostate", peerID, signer, certPEM))
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusForbidden {
		t.Fatalf("want 403, got %v", err)
	}
}

func TestAdminRenamePeer(t *testing.T) {
	env := newTestEnvWithListener(t, false)
	resp := submitLocal(t, env.srv, "node-r", "")
	if _, err := env.srv.Approve(resp.ID, []string{"ops"}, false); err != nil {
		t.Fatal(err)
	}
	handler := env.srv.AdminHandler()
	body, _ := json.Marshal(AdminRenamePeerRequest{PeerName: "node-r", NewPeerName: "node-r2"})
	req := httptest.NewRequest(http.MethodPost, AdminPathPrefix+"rename-peer", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var rec NodeRecord
	if err := json.Unmarshal(w.Body.Bytes(), &rec); err != nil || rec.PeerName != "node-r2" {
		t.Fatalf("rec=%+v err=%v", rec, err)
	}
	body2, _ := json.Marshal(AdminRenamePeerRequest{PeerName: "center", NewPeerName: "x"})
	req2 := httptest.NewRequest(http.MethodPost, AdminPathPrefix+"rename-peer", bytes.NewReader(body2))
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)
	if w2.Code != http.StatusBadRequest && w2.Code != http.StatusConflict {
		t.Fatalf("rename center status=%d", w2.Code)
	}
}

func TestBundlePayloadOrdinaryRenewGolden(t *testing.T) {
	b := &Bundle{
		PeerName: "node-g", PeerID: "12D3KooWTest", Groups: []string{"ops"},
		NotAfter:       time.Unix(1700000000, 0),
		CertPEM:        "-----BEGIN CERT-----\nMIIB\n-----END CERT-----\n",
		CAFiles:        []string{"-----BEGIN CERT-----\nCA\n-----END CERT-----\n"},
		CRLs:           nil,
		ConfigYAML:     "",
		ServerPeerName: "center",
	}
	payload, err := bundlePayload(b)
	if err != nil {
		t.Fatal(err)
	}
	const golden = `{"peername":"node-g","peerid":"12D3KooWTest","groups":["ops"],"not_after":1700000000,"cert":"-----BEGIN CERT-----\nMIIB\n-----END CERT-----\n","ca_files":["-----BEGIN CERT-----\nCA\n-----END CERT-----\n"],"crls":[],"config":"","server_peername":"center"}`
	if string(payload) != golden {
		t.Fatalf("payload changed:\ngot  %s\nwant %s", payload, golden)
	}
	transport, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(transport), "rename_from") {
		t.Fatalf("transport must omit rename keys: %s", transport)
	}
}

func TestBundleTransportOrdinaryRenewGolden(t *testing.T) {
	b := &Bundle{
		PeerName: "node-g", PeerID: "12D3KooWTest", Groups: []string{"db"},
		NotAfter: time.Unix(1700000000, 0),
		CertPEM:  "leaf", CAFiles: []string{"ca"}, ServerPeerName: "center",
	}
	body, err := json.Marshal(RenewResponse{Bundle: b})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "rename_from") {
		t.Fatalf("renew transport changed: %s", body)
	}
}

func TestRenameDualTableRenewS1AndS2(t *testing.T) {
	env := newTestEnv(t)
	dir, peerID, certS1PEM, signer := joinNode(t, env, "dual")
	leafS1, _ := pki.ParseCertificates(certS1PEM)
	s1 := leafS1[0].SerialNumber.String()
	if _, err := env.srv.UpdateGroups("dual", []string{"ci"}); err != nil {
		t.Fatal(err)
	}
	client := NewRenewClient(env.addr, "center", []*x509.Certificate{env.root}, false)
	bS2, err := client.Renew(context.Background(), renewReq(t, dir, "dual", peerID, signer, certS1PEM))
	if err != nil {
		t.Fatal(err)
	}
	certS2PEM := []byte(bS2.CertPEM)
	leafS2, _ := pki.ParseCertificates(certS2PEM)
	s2 := leafS2[0].SerialNumber.String()
	env.srv.mu.Lock()
	rec := env.srv.state.Nodes["dual"]
	if !rec.hasSerial(s2) || !rec.hasSupersededSerial(s1) {
		t.Fatalf("dual table setup: certs=%v superseded=%v", rec.Certs, rec.SupersededCerts)
	}
	env.srv.mu.Unlock()
	if _, err := env.srv.RenamePeer("dual", "dual-new"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		pem        []byte
		wantSerial string
	}{
		{"S1", certS1PEM, s1},
		{"S2", certS2PEM, s2},
	} {
		bundle, err := client.RenewCheck(context.Background(), renewReq(t, dir, "dual", peerID, signer, tc.pem))
		if err != nil || bundle == nil {
			t.Fatalf("%s renew: %v", tc.name, err)
		}
		if bundle.RenameFromSerial != tc.wantSerial || bundle.RenameFromPeerName != "dual" {
			t.Fatalf("%s rename binding = %q / %q", tc.name, bundle.RenameFromPeerName, bundle.RenameFromSerial)
		}
		if bundle.PeerName != "dual-new" {
			t.Fatalf("%s target peername %q", tc.name, bundle.PeerName)
		}
	}
}

func TestRenamePendingApprovedDoesNotBlockTarget(t *testing.T) {
	env := newTestEnv(t)
	_, _, _, _ = joinNode(t, env, "active-src")
	env.srv.mu.Lock()
	env.srv.state.Pending["approved-ghost"] = &PendingRequest{
		ID: "approved-ghost", PeerName: "allowed-target", PeerID: "other-peer-id",
		Status: StatusApproved, ExpiresAt: time.Now().Add(-time.Hour), CreatedAt: time.Now().Add(-2 * time.Hour),
	}
	env.srv.mu.Unlock()
	if _, err := env.srv.RenamePeer("active-src", "allowed-target"); err != nil {
		t.Fatalf("approved pending entry must not block rename target: %v", err)
	}
	env.srv.mu.Lock()
	env.srv.state.Pending["live-pending"] = &PendingRequest{
		ID: "live-pending", PeerName: "blocked-target", PeerID: "other-peer-id",
		Status: StatusPending, ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(),
	}
	env.srv.mu.Unlock()
	if _, err := env.srv.RenamePeer("allowed-target", "blocked-target"); !errors.Is(err, ErrConflict) {
		t.Fatalf("live pending should block rename, got %v", err)
	}
}

func TestPostRenameOrdinaryRenewGoldenBytes(t *testing.T) {
	env := newTestEnv(t)
	dir, peerID, certPEM, signer := joinNode(t, env, "golden-renew")
	if _, err := env.srv.RenamePeer("golden-renew", "golden-new"); err != nil {
		t.Fatal(err)
	}
	client := NewRenewClient(env.addr, "center", []*x509.Certificate{env.root}, false)
	bRename, err := client.Renew(context.Background(), renewReq(t, dir, "golden-renew", peerID, signer, certPEM))
	if err != nil {
		t.Fatal(err)
	}
	if bRename.RenameFromPeerName == "" {
		t.Fatal("first renew after rename must include rename authorization")
	}
	certPath := filepath.Join(dir, "node.crt")
	if err := os.WriteFile(certPath, []byte(bRename.CertPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	b1, err := client.Renew(context.Background(), renewReq(t, dir, "golden-new", peerID, signer, []byte(bRename.CertPEM)))
	if err != nil {
		t.Fatal(err)
	}
	b2, err := client.RenewCheck(context.Background(), renewReq(t, dir, "golden-new", peerID, signer, []byte(b1.CertPEM)))
	if err != nil || b2 != nil {
		t.Fatalf("second renew-check: %v bundle=%v", err, b2 != nil)
	}
	payload, err := bundlePayload(b1)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "rename_from") {
		t.Fatalf("post-rename first install payload still has rename keys")
	}
	transport, _ := json.Marshal(RenewResponse{Bundle: b1})
	if strings.Contains(string(transport), "rename_from") {
		t.Fatalf("transport includes rename keys after install")
	}
	const payloadGoldenPrefix = `{"peername":"golden-new"`
	if !strings.HasPrefix(string(payload), payloadGoldenPrefix) {
		t.Fatalf("post-rename payload prefix changed: %s", payload)
	}
	const transportGoldenPrefix = `{"bundle":{"peername":"golden-new"`
	if !strings.HasPrefix(string(transport), transportGoldenPrefix) {
		t.Fatalf("post-rename transport prefix changed: %s", transport)
	}
}

func TestJoinApprovedBundleNoRenameKeys(t *testing.T) {
	env := newTestEnv(t)
	dir, peerID, certPEM, _ := joinNode(t, env, "join-golden")
	_ = dir
	_ = peerID
	client := NewRenewClient(env.addr, "center", []*x509.Certificate{env.root}, false)
	signer, _ := pki.LoadPrivateKeyFile(filepath.Join(dir, "node.key"))
	csr, _ := pki.CreateCSR(filepath.Join(dir, "node.key"), "join-golden", nil, peerID, nil)
	req, _ := SignRenewRequest(signer.(crypto.Signer), certPEM, csr, "center", time.Now())
	bundle, err := client.RenewCheck(context.Background(), req)
	if err != nil || bundle != nil {
		t.Fatalf("initial join cert should be up to date: %v bundle=%v", err, bundle != nil)
	}
	payload, err := bundlePayload(&Bundle{
		PeerName: "join-golden", PeerID: peerID, Groups: []string{"ops"},
		NotAfter: time.Unix(1700000000, 0), CertPEM: "x", CAFiles: []string{"ca"}, ServerPeerName: "center",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "rename_from") {
		t.Fatal("join-style signed payload must not include rename keys")
	}
}

func TestRenameRejectsReservedSourcePeerName(t *testing.T) {
	env := newTestEnvWithPattern(t, `^[a-z0-9_-]+$`)
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "_acl.yml"), []byte("acl: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := &beginSpyRenamer{}
	env.srv.opts.NodeConfigRenamer = rec
	env.srv.mu.Lock()
	env.srv.state.Nodes["_acl"] = &NodeRecord{
		PeerName: "_acl", PeerID: "12D3KooWACL", Status: NodeActive,
		Groups: []string{"ops"}, Certs: []IssuedCert{{Serial: "1", IssuedAt: time.Now(), NotAfter: time.Now().Add(time.Hour)}},
	}
	env.srv.mu.Unlock()
	if _, err := env.srv.RenamePeer("_acl", "safe-name"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	if rec.beginCalled {
		t.Fatal("Begin must not run for reserved source peername")
	}
	if _, err := os.Stat(filepath.Join(configDir, "_acl.yml")); err != nil {
		t.Fatal("_acl.yml must remain")
	}
}

type beginSpyRenamer struct {
	beginCalled bool
}

func (b *beginSpyRenamer) Begin(old, new string) (NodeConfigRenameHandle, bool, FileSnapshot, error) {
	b.beginCalled = true
	return nil, false, FileSnapshot{}, nil
}
func (b *beginSpyRenamer) Rollback(NodeConfigRenameHandle, FileSnapshot) (bool, bool, error) {
	return false, false, nil
}
func (b *beginSpyRenamer) Commit(NodeConfigRenameHandle) {}
func (b *beginSpyRenamer) Close(NodeConfigRenameHandle)  {}
func (b *beginSpyRenamer) LayoutDigest(NodeConfigRenameHandle, FileSnapshot) RenameLayoutDigest {
	return RenameLayoutDigest{}
}

func newTestEnvWithPattern(t *testing.T, pattern string) *testEnv {
	t.Helper()
	env := newTestEnvWithListener(t, false)
	env.srv.namePattern = regexp.MustCompile(pattern)
	return env
}
