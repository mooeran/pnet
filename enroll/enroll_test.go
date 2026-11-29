package enroll

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pnet/config"
	"pnet/pki"
)

type testEnv struct {
	srv      *Server
	root     *x509.Certificate
	rootFile string
	addr     string

	mu   sync.Mutex
	crls [][]byte
	set  *pki.CRLSet
}

func newTestEnv(t *testing.T) *testEnv {
	return newTestEnvWithListener(t, true)
}

func newTestEnvWithListener(t *testing.T, listen bool) *testEnv {
	t.Helper()
	dir := t.TempDir()
	rootCert, rootKey := filepath.Join(dir, "root.crt"), filepath.Join(dir, "root.key")
	interCert, interKey := filepath.Join(dir, "inter.crt"), filepath.Join(dir, "inter.key")
	if _, err := pki.GenerateCA(rootCert, rootKey, "root", []string{"ops"}, 365, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.GenerateIntermediateCA(interCert, interKey, "issuer", []string{"ops"}, rootCert, rootKey, 365, 0); err != nil {
		t.Fatal(err)
	}
	roots, rootCerts, err := pki.LoadCertPool([]string{rootCert})
	if err != nil {
		t.Fatal(err)
	}
	env := &testEnv{root: rootCerts[0], rootFile: rootCert, set: pki.NewCRLSet()}
	env.addr = "127.0.0.1:8443"
	var ln net.Listener
	if listen {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		env.addr = ln.Addr().String()
	}
	env.srv, err = NewServer(ServerOptions{
		Listen:         env.addr,
		PublicAddr:     env.addr,
		IssuerCertFile: interCert,
		IssuerKeyFile:  interKey,
		CAFiles:        []string{rootCert},
		StateFile:      filepath.Join(dir, "state", "enroll.json"),
		CertValidity:   24 * time.Hour,
		PendingTTL:     time.Hour,
		MaxPending:     10,
		NamePattern:    config.DefaultEnrollNamePattern,
		DefaultGroups:  []string{"ops"},
		ServerPeerName: "center",
		Revocations:    env.set,
		ClientConfig: func(string, []string) ([]byte, error) {
			return []byte("p2p:\n  boot_addrs: [/ip4/127.0.0.1/tcp/4101/p2p/12D3KooWExample]\n  config_sync_peer: center\n"), nil
		},
		OnCRL: func(der []byte, chain []*x509.Certificate) {
			env.mu.Lock()
			env.crls = append(env.crls, der)
			env.mu.Unlock()
			if _, err := env.set.Add(der, chain, roots); err != nil {
				t.Errorf("published CRL does not verify: %v", err)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if listen {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		if err := env.srv.Serve(ctx, ln); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

func (e *testEnv) token(t *testing.T, authKey string) Token {
	t.Helper()
	tok, err := ParseToken(e.srv.JoinToken(authKey))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (e *testEnv) waitPending(t *testing.T, peerName string) PendingView {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, p := range e.srv.Pending() {
			if p.PeerName == peerName {
				return p
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no pending request for %s", peerName)
	return PendingView{}
}

type joinOutcome struct {
	result *JoinResult
	err    error
}

func startJoin(t *testing.T, tok Token, dir, name string) <-chan joinOutcome {
	t.Helper()
	ch := make(chan joinOutcome, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		res, err := Join(ctx, JoinOptions{Token: tok, Dir: dir, PeerName: name, Hostname: name})
		ch <- joinOutcome{res, err}
	}()
	return ch
}

func waitJoin(t *testing.T, ch <-chan joinOutcome) *JoinResult {
	t.Helper()
	select {
	case out := <-ch:
		if out.err != nil {
			t.Fatalf("join: %v", out.err)
		}
		return out.result
	case <-time.After(20 * time.Second):
		t.Fatal("join timed out")
		return nil
	}
}

func TestJoinApproveRenewRevoke(t *testing.T) {
	env := newTestEnv(t)
	dir := t.TempDir()
	done := startJoin(t, env.token(t, ""), dir, "node1")

	pending := env.waitPending(t, "node1")
	if pending.Conflict != "" {
		t.Fatalf("unexpected conflict: %s", pending.Conflict)
	}
	if _, err := env.srv.Approve(strings.ToLower(pending.Code), nil, false); err != nil {
		t.Fatalf("approve: %v", err)
	}
	result := waitJoin(t, done)
	if !result.ConfigWritten || VerificationCode(result.PeerID) != pending.Code {
		t.Fatalf("result = %+v", result)
	}

	cfg, err := config.Load(result.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("written config invalid: %v", err)
	}
	if cfg.Enroll.Server != env.addr || cfg.Enroll.ServerPeerName != "center" || cfg.P2P.ConfigSyncPeer != "center" {
		t.Fatalf("config = %+v / %+v", cfg.Enroll, cfg.P2P)
	}
	verified, err := pki.VerifyCertificate(pki.VerifyOptions{CertFile: cfg.P2P.NodeCertFile, CAFiles: cfg.P2P.CAFiles, KeyFile: cfg.P2P.NodeKeyFile})
	if err != nil {
		t.Fatalf("verify enrolled cert: %v", err)
	}
	if verified.Identity.PeerName != "node1" || len(verified.Identity.Roles) != 0 {
		t.Fatalf("identity = %+v", verified.Identity)
	}

	certPEM, err := os.ReadFile(cfg.P2P.NodeCertFile)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pki.ParseCertificates(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := pki.LoadPrivateKeyFile(cfg.P2P.NodeKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	renew := func() (*Bundle, error) {
		csr, err := pki.CreateCSR(cfg.P2P.NodeKeyFile, "node1", nil, result.PeerID, nil)
		if err != nil {
			return nil, err
		}
		req, err := SignRenewRequest(rawKey.(crypto.Signer), certPEM, csr, "center", time.Now())
		if err != nil {
			return nil, err
		}
		client := NewRenewClient(env.addr, "center", []*x509.Certificate{env.root}, false)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return client.Renew(ctx, req)
	}
	bundle, err := renew()
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	renewed, err := pki.ParseCertificates([]byte(bundle.CertPEM))
	if err != nil {
		t.Fatal(err)
	}
	if renewed[0].SerialNumber.Cmp(leaf[0].SerialNumber) == 0 {
		t.Fatal("renewal returned the same certificate")
	}
	if bundle.ConfigYAML != "" {
		t.Fatal("renewal must not carry a bootstrap config")
	}
	tampered := *bundle
	tampered.ConfigYAML = "p2p: {}\n"
	if err := verifyBundleSignature(&tampered, []*x509.Certificate{env.root}); err == nil {
		t.Fatal("tampered bundle signature was accepted")
	}

	// A renewal request aimed at a different server peername is rejected.
	csr, err := pki.CreateCSR(cfg.P2P.NodeKeyFile, "node1", nil, result.PeerID, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrongReq, err := SignRenewRequest(rawKey.(crypto.Signer), certPEM, csr, "not-center", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wrong := NewRenewClient(env.addr, "not-center", []*x509.Certificate{env.root}, false)
	if _, err := wrong.Renew(context.Background(), wrongReq); err == nil {
		t.Fatal("expected server identity mismatch")
	}

	if _, err := env.srv.Revoke("node1"); err != nil {
		t.Fatal(err)
	}
	if !env.set.IsRevoked(leaf[0]) || !env.set.IsRevoked(renewed[0]) {
		t.Fatal("revocation must cover every issued certificate")
	}
	if _, err := renew(); err == nil {
		t.Fatal("renewal with a revoked certificate must fail")
	}
	nodes := env.srv.Nodes()
	if len(nodes) != 1 || nodes[0].Status != NodeRevoked {
		t.Fatalf("nodes = %+v", nodes)
	}

	// The same key cannot re-join a revoked name.
	resp, err := NewJoinClient(env.token(t, "")).Enroll(context.Background(), enrollRequestFor(t, cfg.P2P.NodeKeyFile, "node1"))
	var httpErr *HTTPError
	if err == nil || !errors.As(err, &httpErr) || httpErr.Status != 403 {
		t.Fatalf("revoked re-join: resp=%+v err=%v", resp, err)
	}
}

func enrollRequestFor(t *testing.T, keyFile, name string) EnrollRequest {
	t.Helper()
	csr, err := pki.CreateCSR(keyFile, name, nil, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	return EnrollRequest{CSRPEM: string(csr)}
}

func TestJoinWithAuthKeyAndConflicts(t *testing.T) {
	env := newTestEnv(t)
	plain, _, err := env.srv.CreateAuthKey([]string{"ci"}, false, time.Hour, "test")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	result := waitJoin(t, startJoin(t, env.token(t, plain), dir, "node2"))
	if result.PeerName != "node2" {
		t.Fatalf("result = %+v", result)
	}
	nodes := env.srv.Nodes()
	if len(nodes) != 1 || nodes[0].Groups[0] != "ci" {
		t.Fatalf("nodes = %+v", nodes)
	}

	// Single-use key is spent.
	other := filepath.Join(t.TempDir(), "node.key")
	if _, err := pki.GenerateNodeKey(other); err != nil {
		t.Fatal(err)
	}
	req := enrollRequestFor(t, other, "node3")
	req.AuthKey = plain
	if _, err := NewJoinClient(env.token(t, "")).Enroll(context.Background(), req); err == nil {
		t.Fatal("spent auth key must be rejected")
	}

	// Same key re-joining is re-issued without approval.
	again := waitJoin(t, startJoin(t, env.token(t, ""), dir, "node2"))
	if again.ConfigWritten {
		t.Fatal("existing pnet.yml must be kept")
	}

	// A different key claiming node2 waits for approval and conflicts.
	req = enrollRequestFor(t, other, "node2")
	resp, err := NewJoinClient(env.token(t, "")).Enroll(context.Background(), req)
	if err != nil || resp.Status != StatusPending {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
	pending := env.waitPending(t, "node2")
	if pending.Conflict == "" {
		t.Fatal("expected conflict marker")
	}
	if _, err := env.srv.Approve(pending.ID, nil, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("approve without force: %v", err)
	}
	if _, err := env.srv.Approve(pending.ID, nil, true); err != nil {
		t.Fatalf("approve with force: %v", err)
	}
	env.mu.Lock()
	crlCount := len(env.crls)
	env.mu.Unlock()
	if crlCount == 0 {
		t.Fatal("forced replacement must publish a CRL revoking the old certificate")
	}
}

func TestJoinRejectsWrongCAPin(t *testing.T) {
	env := newTestEnv(t)
	tok := env.token(t, "")
	tok.CAFingerprint = "sha256:" + strings.Repeat("00", 32)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dir := t.TempDir()
	_, err := Join(ctx, JoinOptions{Token: tok, Dir: dir, PeerName: "node1"})
	if err == nil || !strings.Contains(err.Error(), "pinned CA") {
		t.Fatalf("err = %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "pnet.yml")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("wrong pin installed a config: %v", statErr)
	}
}

func TestTokenRoundTrip(t *testing.T) {
	tok := Token{Server: "ctl.example.com:8443", CAFingerprint: "sha256:" + strings.Repeat("ab", 32), ServerPeerName: "center", AuthKey: "pnetkey-1", TLS: true}
	got, err := ParseToken(tok.String())
	if err != nil {
		t.Fatal(err)
	}
	if got != tok {
		t.Fatalf("got %+v want %+v", got, tok)
	}
	for _, bad := range []string{"https://x:1?ca=sha256:00", "pnetjoin://nohost?ca=sha256:" + strings.Repeat("ab", 32) + "&peer=c", "pnetjoin://h:1?peer=c"} {
		if _, err := ParseToken(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestRejectedRequest(t *testing.T) {
	env := newTestEnv(t)
	done := startJoin(t, env.token(t, ""), t.TempDir(), "node4")
	pending := env.waitPending(t, "node4")
	if err := env.srv.Reject(pending.Code, "unknown machine"); err != nil {
		t.Fatal(err)
	}
	select {
	case out := <-done:
		if out.err == nil || !strings.Contains(out.err.Error(), "unknown machine") {
			t.Fatalf("err = %v", out.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("join did not observe rejection")
	}
}

func TestApproveConfigFailureLeavesNoNode(t *testing.T) {
	env := newTestEnv(t)
	env.srv.opts.ClientConfig = func(string, []string) ([]byte, error) { return nil, errors.New("no boot addrs") }
	keyFile := filepath.Join(t.TempDir(), "node.key")
	if _, err := pki.GenerateNodeKey(keyFile); err != nil {
		t.Fatal(err)
	}
	if _, err := NewJoinClient(env.token(t, "")).Enroll(context.Background(), enrollRequestFor(t, keyFile, "node5")); err != nil {
		t.Fatal(err)
	}
	pending := env.waitPending(t, "node5")
	if _, err := env.srv.Approve(pending.ID, nil, false); err == nil {
		t.Fatal("expected config render error")
	}
	if len(env.srv.Nodes()) != 0 || len(env.srv.Pending()) != 1 {
		t.Fatalf("nodes=%v pending=%v", env.srv.Nodes(), env.srv.Pending())
	}
}

func TestMemberLeafCannotImpersonateEnroll(t *testing.T) {
	dir := t.TempDir()
	rootCert, rootKey := filepath.Join(dir, "root.crt"), filepath.Join(dir, "root.key")
	interCert, interKey := filepath.Join(dir, "inter.crt"), filepath.Join(dir, "inter.key")
	if _, err := pki.GenerateCA(rootCert, rootKey, "root", []string{"ops"}, 30, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.GenerateIntermediateCA(interCert, interKey, "issuer", []string{"ops"}, rootCert, rootKey, 30, 0); err != nil {
		t.Fatal(err)
	}
	memberCert, memberKey := filepath.Join(dir, "member.crt"), filepath.Join(dir, "member.key")
	if _, err := pki.IssueNodeCert(memberKey, memberCert, "other", []string{"ops"}, interCert, interKey, 1, nil); err != nil {
		t.Fatal(err)
	}
	rootPEM, err := os.ReadFile(rootCert)
	if err != nil {
		t.Fatal(err)
	}
	interPEM, err := os.ReadFile(interCert)
	if err != nil {
		t.Fatal(err)
	}
	memberPEM, err := os.ReadFile(memberCert)
	if err != nil {
		t.Fatal(err)
	}
	_, rootCerts, err := pki.LoadCertPool([]string{rootCert})
	if err != nil {
		t.Fatal(err)
	}
	pin := CAFingerprint(rootCerts[0])
	memberPriv, err := pki.LoadPrivateKeyFile(memberKey)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(EnrollResponse{Status: StatusPending, ID: "abc", Code: "AAAA-BBBB", ServerPeerName: "center"})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signBytes(memberPriv.(ed25519.PrivateKey), responsePayload(purposeEnroll, 0, body))
	if err != nil {
		t.Fatal(err)
	}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(signedResponse{
			Purpose: purposeEnroll, Nonce: 0, Body: body,
			SignerCertPEM: string(memberPEM) + string(interPEM) + string(rootPEM),
			Signature:     sig,
		})
	}))
	defer fake.Close()
	tok := Token{Server: strings.TrimPrefix(fake.URL, "http://"), CAFingerprint: pin, ServerPeerName: "center"}
	if _, err := NewJoinClient(tok).Enroll(context.Background(), EnrollRequest{CSRPEM: "x"}); err == nil || !strings.Contains(err.Error(), "not an issuing CA") {
		t.Fatalf("member-signed enroll response: %v", err)
	}

	victimKey := filepath.Join(dir, "victim.key")
	peerID, err := pki.GenerateNodeKey(victimKey)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := pki.CreateCSR(victimKey, "node1", nil, peerID, nil)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.ParseCSRPEM(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	interCerts, err := pki.LoadCertificateFile(interCert)
	if err != nil {
		t.Fatal(err)
	}
	interPriv, err := pki.LoadPrivateKeyFile(interKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pki.IssueLeafFromCSR(interCerts[0], interPriv, csr, pki.LeafRequest{
		PeerName: "node1", PeerID: peerID, Groups: []string{"ops"}, Validity: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle := &Bundle{
		PeerName: "node1", PeerID: peerID, Groups: []string{"ops"}, NotAfter: leaf.NotAfter,
		CertPEM: string(pki.EncodeCertsPEM(leaf, interCerts[0])), CAFiles: []string{string(rootPEM)},
		ServerPeerName: "center", ConfigYAML: "p2p:\n  config_sync_peer: other\n",
	}
	payload, err := bundlePayload(bundle)
	if err != nil {
		t.Fatal(err)
	}
	bundle.Signature, err = signBytes(memberPriv.(ed25519.PrivateKey), payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundle(bundle, peerID, pin); err == nil {
		t.Fatal("bundle signed by a member leaf was accepted")
	}

	atkCert, atkKey := filepath.Join(dir, "atk.crt"), filepath.Join(dir, "atk.key")
	if _, err := pki.GenerateCA(atkCert, atkKey, "attacker", []string{"ops"}, 1, 0); err != nil {
		t.Fatal(err)
	}
	atkCerts, err := pki.LoadCertificateFile(atkCert)
	if err != nil {
		t.Fatal(err)
	}
	atkPriv, err := pki.LoadPrivateKeyFile(atkKey)
	if err != nil {
		t.Fatal(err)
	}
	atkPEM, err := os.ReadFile(atkCert)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := pki.IssueLeafFromCSR(atkCerts[0], atkPriv, csr, pki.LeafRequest{
		PeerName: "node1", PeerID: peerID, Groups: []string{"ops"}, Validity: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	hostile := &Bundle{
		PeerName: "node1", PeerID: peerID, Groups: []string{"ops"}, NotAfter: forged.NotAfter,
		CertPEM: string(pki.EncodeCertsPEM(forged, atkCerts[0])), CAFiles: []string{string(rootPEM), string(atkPEM)},
		ServerPeerName: "center", ConfigYAML: "p2p:\n  config_sync_peer: attacker\n",
	}
	hostilePayload, err := bundlePayload(hostile)
	if err != nil {
		t.Fatal(err)
	}
	hostile.Signature, err = signBytes(atkPriv.(ed25519.PrivateKey), hostilePayload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundle(hostile, peerID, pin); err == nil {
		t.Fatal("bundle issued by an unpinned CA was accepted")
	}

	replayBody := []byte(`{"bundle":{"server_peername":"center"}}`)
	replaySig, err := signBytes(interPriv.(ed25519.PrivateKey), responsePayload(purposeEnroll, 0, replayBody))
	if err != nil {
		t.Fatal(err)
	}
	replay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(signedResponse{
			Purpose: purposeEnroll, Nonce: 0, Body: replayBody,
			SignerCertPEM: string(interPEM) + string(rootPEM), Signature: replaySig,
		})
	}))
	defer replay.Close()
	renewReq, err := SignRenewRequest(memberPriv.(crypto.Signer), memberPEM, []byte("csr"), "center", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	client := NewRenewClient(strings.TrimPrefix(replay.URL, "http://"), "center", rootCerts, false)
	if _, err := client.Renew(context.Background(), renewReq); err == nil || !strings.Contains(err.Error(), "purpose/nonce") {
		t.Fatalf("replayed enroll response as renewal: %v", err)
	}

	approved, err := json.Marshal(EnrollResponse{Status: StatusApproved, ServerPeerName: "center"})
	if err != nil {
		t.Fatal(err)
	}
	const capturedNonce = int64(42)
	approvedSig, err := signBytes(interPriv.(ed25519.PrivateKey), responsePayload(purposeEnroll, capturedNonce, approved))
	if err != nil {
		t.Fatal(err)
	}
	replayed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(signedResponse{
			Purpose: purposeEnroll, Nonce: capturedNonce, Body: approved,
			SignerCertPEM: string(interPEM) + string(rootPEM), Signature: approvedSig,
		})
	}))
	defer replayed.Close()
	joinTok := Token{Server: strings.TrimPrefix(replayed.URL, "http://"), CAFingerprint: pin, ServerPeerName: "center"}
	if _, err := NewJoinClient(joinTok).Enroll(context.Background(), EnrollRequest{CSRPEM: "x"}); err == nil || !strings.Contains(err.Error(), "purpose/nonce") {
		t.Fatalf("replayed enroll approval: %v", err)
	}
}

func TestUpdateGroupsRevokesOldCertAndAllowsSupersededRenewCheck(t *testing.T) {
	env := newTestEnv(t)
	plain, _, err := env.srv.CreateAuthKey([]string{"ops"}, false, time.Hour, "group-change")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	res := waitJoin(t, startJoin(t, env.token(t, plain), dir, "node-g"))
	cfg, err := config.Load(res.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := pki.LoadPrivateKeyFile(cfg.P2P.NodeKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(cfg.P2P.NodeCertFile)
	if err != nil {
		t.Fatal(err)
	}
	leaf1, err := pki.ParseCertificates(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	signCheck := func(curPEM []byte) RenewRequest {
		csr, err := pki.CreateCSR(cfg.P2P.NodeKeyFile, "node-g", nil, res.PeerID, nil)
		if err != nil {
			t.Fatal(err)
		}
		req, err := SignRenewRequest(rawKey.(crypto.Signer), curPEM, csr, "center", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	client := NewRenewClient(env.addr, "center", []*x509.Certificate{env.root}, false)

	// 1. Fresh cert with matching groups is up to date (no cert minted).
	bundle, err := client.RenewCheck(context.Background(), signCheck(certPEM))
	if err != nil || bundle != nil {
		t.Fatalf("expected UpToDate (nil bundle, nil err), got bundle=%v err=%v", bundle != nil, err)
	}

	// 2. Validation & no-op behavior of UpdateGroups.
	if _, err := env.srv.UpdateGroups("", []string{"ci"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty peername err = %v", err)
	}
	if _, err := env.srv.UpdateGroups("node-g", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty groups err = %v", err)
	}
	if _, err := env.srv.UpdateGroups("node-g", []string{"bad:group"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("colon group err = %v", err)
	}
	if _, err := env.srv.UpdateGroups("missing", []string{"ci"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown node err = %v", err)
	}
	if _, err := env.srv.UpdateGroups("node-g", []string{"ops"}); err != nil {
		t.Fatalf("idempotent UpdateGroups err = %v", err)
	}
	env.mu.Lock()
	crlsBefore := len(env.crls)
	env.mu.Unlock()
	if crlsBefore != 0 {
		t.Fatalf("idempotent UpdateGroups should not publish CRL, got %d", crlsBefore)
	}

	// 3. Changing groups revokes leaf1 immediately and tracks it in SupersededCerts.
	updated, err := env.srv.UpdateGroups("node-g", []string{"ci", "dev"})
	if err != nil {
		t.Fatalf("UpdateGroups: %v", err)
	}
	if len(updated.Groups) != 2 || updated.Groups[0] != "ci" || updated.Groups[1] != "dev" {
		t.Fatalf("updated groups = %v", updated.Groups)
	}
	if !env.set.IsRevoked(leaf1[0]) {
		t.Fatal("old certificate must be revoked immediately after UpdateGroups")
	}
	revokedList, crlNum := env.srv.Revocations()
	if crlNum <= 0 || len(revokedList) != 1 || revokedList[0].Reason != "group-change" {
		t.Fatalf("revocations = (%+v, %d), want reason=group-change", revokedList, crlNum)
	}

	// 4. Chained UpdateGroups before client checks still converges to latest groups.
	if _, err := env.srv.UpdateGroups("node-g", []string{"db"}); err != nil {
		t.Fatalf("second UpdateGroups: %v", err)
	}

	// 5. Client presents revoked superseded leaf1 -> RenewCheck issues leaf2 with latest ["db"].
	bundle, err = client.RenewCheck(context.Background(), signCheck(certPEM))
	if err != nil || bundle == nil {
		t.Fatalf("RenewCheck with superseded cert failed: bundle=%v err=%v", bundle, err)
	}
	leaf2, err := pki.ParseCertificates([]byte(bundle.CertPEM))
	if err != nil {
		t.Fatal(err)
	}
	if leaf2[0].SerialNumber.Cmp(leaf1[0].SerialNumber) == 0 {
		t.Fatal("RenewCheck must issue a new serial")
	}
	if id := pki.ExtractIdentity(leaf2[0]); len(id.Groups) != 1 || id.Groups[0] != "db" || id.PeerID != res.PeerID {
		t.Fatalf("renewed identity = %+v, want groups=[db] peerid=%s", id, res.PeerID)
	}
	if env.set.IsRevoked(leaf2[0]) {
		t.Fatal("new certificate must not be revoked")
	}

	// 6. Calling RenewCheck with leaf2 returns UpToDate.
	bundle3, err := client.RenewCheck(context.Background(), signCheck([]byte(bundle.CertPEM)))
	if err != nil || bundle3 != nil {
		t.Fatalf("expected UpToDate after renewal, got bundle=%v err=%v", bundle3 != nil, err)
	}

	// 7. Full Revoke permanently blocks BOTH leaf1 and leaf2 from Renew and RenewCheck.
	if _, err := env.srv.Revoke("node-g"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.srv.UpdateGroups("node-g", []string{"ops"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateGroups on revoked node err = %v, want ErrConflict", err)
	}
	for _, oldPEM := range [][]byte{certPEM, []byte(bundle.CertPEM)} {
		if _, err := client.Renew(context.Background(), signCheck(oldPEM)); err == nil {
			t.Fatal("revoked node must be rejected by Renew")
		}
		if _, err := client.RenewCheck(context.Background(), signCheck(oldPEM)); err == nil {
			t.Fatal("revoked node must be rejected by RenewCheck")
		}
	}
}

func TestOfflineRevokedCertCannotRenewWhileNodeActive(t *testing.T) {
	env := newTestEnv(t)
	plain, _, err := env.srv.CreateAuthKey([]string{"ops"}, false, time.Hour, "offline-crl")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	res := waitJoin(t, startJoin(t, env.token(t, plain), dir, "node-crl"))
	certPEM, err := os.ReadFile(filepath.Join(dir, "node.crt"))
	if err != nil {
		t.Fatal(err)
	}
	certs, err := pki.ParseCertificates(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	// Mark cert as revoked in Revocations WITHOUT going through UpdateGroups/SupersededCerts.
	env.srv.mu.Lock()
	env.srv.appendRevokedUniqueLocked(RevokedEntry{
		Serial:    certs[0].SerialNumber.String(),
		PeerName:  "node-crl",
		RevokedAt: time.Now(),
		NotAfter:  certs[0].NotAfter,
	})
	crlDER, err := env.srv.regenerateCRLLocked(time.Now())
	env.srv.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	env.srv.publishCRL(crlDER)

	rawKey, err := pki.LoadPrivateKeyFile(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.CreateCSR(filepath.Join(dir, "node.key"), "node-crl", nil, res.PeerID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req, err := SignRenewRequest(rawKey.(crypto.Signer), certPEM, csr, "center", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	client := NewRenewClient(env.addr, "center", []*x509.Certificate{env.root}, false)
	var httpErr *HTTPError
	if _, err := client.RenewCheck(context.Background(), req); !errors.As(err, &httpErr) || httpErr.Status != http.StatusUnauthorized {
		t.Fatalf("offline-revoked cert in RenewCheck err = %v, want 401", err)
	}
	if _, err := client.Renew(context.Background(), req); !errors.As(err, &httpErr) || httpErr.Status != http.StatusUnauthorized {
		t.Fatalf("offline-revoked cert in Renew err = %v, want 401", err)
	}
	if _, err := env.srv.UpdateGroups("node-crl", []string{"ci"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateGroups on offline-revoked cert err = %v, want ErrConflict", err)
	}
	// Verify leading expired cert + active offline-revoked cert does not corrupt record.Certs on error.
	env.srv.mu.Lock()
	expiredDummy := IssuedCert{Serial: "999999999", IssuedAt: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}
	nodeRec := env.srv.state.Nodes["node-crl"]
	nodeRec.Certs = append([]IssuedCert{expiredDummy}, nodeRec.Certs...)
	wantCerts := append([]IssuedCert(nil), nodeRec.Certs...)
	env.srv.mu.Unlock()
	if _, err := env.srv.UpdateGroups("node-crl", []string{"ci"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateGroups with expired+revoked cert err = %v, want ErrConflict", err)
	}
	for _, n := range env.srv.Nodes() {
		if n.PeerName == "node-crl" {
			if len(n.SupersededCerts) != 0 {
				t.Fatalf("offline-revoked cert must not enter SupersededCerts: %+v", n.SupersededCerts)
			}
			if len(n.Certs) != len(wantCerts) || n.Certs[0].Serial != wantCerts[0].Serial || n.Certs[1].Serial != wantCerts[1].Serial {
				t.Fatalf("UpdateGroups error mutated record.Certs: got %+v want %+v", n.Certs, wantCerts)
			}
		}
	}
}

func TestAdminHandlerSetGroups(t *testing.T) {
	env := newTestEnvWithListener(t, false)
	resp := submitLocal(t, env.srv, "node-a", "")
	if _, err := env.srv.Approve(resp.ID, []string{"ops"}, false); err != nil {
		t.Fatal(err)
	}
	handler := env.srv.AdminHandler()
	body, err := json.Marshal(AdminSetGroupsRequest{PeerName: "node-a", Groups: []string{"ci", "staging"}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, AdminPathPrefix+"set-groups", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("set-groups status=%d body=%s", w.Code, w.Body.String())
	}
	var rec NodeRecord
	if err := json.Unmarshal(w.Body.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.Groups) != 2 || rec.Groups[0] != "ci" || rec.Groups[1] != "staging" {
		t.Fatalf("unexpected record = %+v", rec)
	}
}
