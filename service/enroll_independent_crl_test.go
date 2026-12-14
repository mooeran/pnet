package service

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pnet/config"
	"pnet/enroll"
	"pnet/pki"
)

func crlCacheDir(dir string) string {
	return filepath.Join(dir, "crl-cache")
}

func setupEnrollRuntimeForCRLApply(t *testing.T, ctx context.Context, dir string) (*nodeRuntime, *enroll.Server, string, string, []*x509.Certificate, []*x509.Certificate) {
	t.Helper()
	rootCert, rootKey := filepath.Join(dir, "root.crt"), filepath.Join(dir, "root.key")
	interCert, interKey := filepath.Join(dir, "inter.crt"), filepath.Join(dir, "inter.key")
	if _, err := pki.GenerateCA(rootCert, rootKey, "root", []string{"ops"}, 365, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.GenerateIntermediateCA(interCert, interKey, "issuer", []string{"ops"}, rootCert, rootKey, 365, 0); err != nil {
		t.Fatal(err)
	}
	interPEM, err := os.ReadFile(interCert)
	if err != nil {
		t.Fatal(err)
	}
	interCerts, err := pki.ParseCertificates(interPEM)
	if err != nil || len(interCerts) == 0 {
		t.Fatal(err)
	}
	_, rootCerts, err := pki.LoadCertPool([]string{rootCert})
	if err != nil {
		t.Fatal(err)
	}
	chain := []*x509.Certificate{interCerts[0], rootCerts[0]}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	stateFile := filepath.Join(dir, "enroll.json")
	cfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:     []string{rootCert},
			CRLCacheDir: crlCacheDir(dir),
		},
		EnrollServer: config.EnrollServerConfig{
			Enabled:    true,
			Listen:     ln.Addr().String(),
			StateFile:  stateFile,
			CACertFile: interCert,
			CAKeyFile:  interKey,
		},
	}
	rt := newNodeRuntime(cfg, nil, pki.Identity{PeerName: "center", Groups: []string{"ops"}}, nil)
	rt.revocations = pki.NewCRLSet()
	srv, err := enroll.NewServer(enroll.ServerOptions{
		Listen:         ln.Addr().String(),
		PublicAddr:     ln.Addr().String(),
		IssuerCertFile: interCert,
		IssuerKeyFile:  interKey,
		CAFiles:        []string{rootCert},
		StateFile:      stateFile,
		CertValidity:   24 * time.Hour,
		PendingTTL:     time.Hour,
		MaxPending:     10,
		NamePattern:    config.DefaultEnrollNamePattern,
		DefaultGroups:  []string{"ops"},
		ServerPeerName: "center",
		Revocations:    rt.revocations,
		ClientConfig: func(string, []string) ([]byte, error) {
			return []byte("p2p:\n  boot_addrs: [/ip4/127.0.0.1/tcp/4101/p2p/12D3KooWExample]\n  config_sync_peer: center\n"), nil
		},
		OnCRL: func(der []byte, chain []*x509.Certificate) {
			if _, err := rt.applyCRL(ctx, der, chain, "enroll-server"); err != nil {
				t.Errorf("OnCRL applyCRL: %v", err)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.enrollServer.Store(srv)
	if err := srv.Serve(ctx, ln); err != nil {
		t.Fatal(err)
	}
	return rt, srv, ln.Addr().String(), stateFile, chain, rootCerts
}

func stopEnrollServer(cancel context.CancelFunc) {
	cancel()
	time.Sleep(50 * time.Millisecond)
}

// freshEnrollFromSavedState loads persisted CRL cache and enroll state the way
// production does after restart, but does not start HTTP yet (currentCRL empty).
func freshEnrollFromSavedState(t *testing.T, dir, rootCert, interCert, interKey, stateFile string) (*nodeRuntime, *enroll.Server, net.Listener, []*x509.Certificate, []*x509.Certificate) {
	t.Helper()
	interPEM, err := os.ReadFile(interCert)
	if err != nil {
		t.Fatal(err)
	}
	interCerts, err := pki.ParseCertificates(interPEM)
	if err != nil || len(interCerts) == 0 {
		t.Fatal(err)
	}
	_, rootCerts, err := pki.LoadCertPool([]string{rootCert})
	if err != nil {
		t.Fatal(err)
	}
	chain := []*x509.Certificate{interCerts[0], rootCerts[0]}
	cfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:     []string{rootCert},
			CRLCacheDir: crlCacheDir(dir),
		},
		EnrollServer: config.EnrollServerConfig{
			Enabled:    true,
			StateFile:  stateFile,
			CACertFile: interCert,
			CAKeyFile:  interKey,
		},
	}
	revocations := pki.NewCRLSet()
	loadInitialCRLs(cfg, revocations)
	issuerKey := pki.CRLIssuerKey(interCerts[0].RawSubject)
	if _, ok := revocations.Get(issuerKey); !ok {
		t.Fatal("expected cached CRL in revocation set after loadInitialCRLs")
	}
	rt := newNodeRuntime(cfg, nil, pki.Identity{PeerName: "center", Groups: []string{"ops"}}, nil)
	rt.revocations = revocations
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srvCtx := context.Background()
	srv, err := enroll.NewServer(enroll.ServerOptions{
		Listen:         ln.Addr().String(),
		PublicAddr:     ln.Addr().String(),
		IssuerCertFile: interCert,
		IssuerKeyFile:  interKey,
		CAFiles:        []string{rootCert},
		StateFile:      stateFile,
		CertValidity:   24 * time.Hour,
		PendingTTL:     time.Hour,
		MaxPending:     10,
		NamePattern:    config.DefaultEnrollNamePattern,
		DefaultGroups:  []string{"ops"},
		ServerPeerName: "center",
		Revocations:    rt.revocations,
		ClientConfig: func(string, []string) ([]byte, error) {
			return []byte("p2p:\n  boot_addrs: [/ip4/127.0.0.1/tcp/4101/p2p/12D3KooWExample]\n  config_sync_peer: center\n"), nil
		},
		OnCRL: func(der []byte, chain []*x509.Certificate) {
			if _, err := rt.applyCRL(srvCtx, der, chain, "enroll-server"); err != nil {
				t.Errorf("OnCRL applyCRL: %v", err)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.enrollServer.Store(srv)
	return rt, srv, ln, chain, rootCerts
}

func productionStartEnrollServer(t *testing.T, ctx context.Context, srv *enroll.Server, ln net.Listener) {
	t.Helper()
	if err := srv.Serve(ctx, ln); err != nil {
		t.Fatal(err)
	}
	if err := srv.ReconcileRevocationsFromHeldCRL(); err != nil {
		t.Fatal(err)
	}
}

func requireCRLCacheFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(crlCacheDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	var pemCount int
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".pem" {
			pemCount++
		}
	}
	if pemCount == 0 {
		t.Fatal("expected at least one cached CRL pem on disk")
	}
}

func gossipIndependentCRL(t *testing.T, rt *nodeRuntime, ctx context.Context, interCert *x509.Certificate, issuerKey crypto.PrivateKey, chain []*x509.Certificate, serial string) {
	t.Helper()
	newer, err := pki.CreateCRLDER(interCert, issuerKey, []pki.RevokedSerial{{Serial: serial, RevokedAt: time.Now()}}, big.NewInt(time.Now().UnixNano()+1000), time.Now(), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	updated, err := rt.applyCRL(ctx, newer, chain, "member-sync:test")
	if err != nil {
		t.Fatal(err)
	}
	if !updated {
		t.Fatal("applyCRL did not accept newer independent CRL")
	}
}

func assertStateFileRevokedIndependent(t *testing.T, stateFile, serial string) {
	t.Helper()
	data, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Revoked []enroll.RevokedEntry `json:"revoked"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range doc.Revoked {
		if r.Serial == serial && r.Independent {
			return
		}
	}
	t.Fatalf("state file missing independent revocation for %s: %s", serial, data)
}

func assertStateFileRevokedNotIndependent(t *testing.T, stateFile, serial string) {
	t.Helper()
	data, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Revoked []enroll.RevokedEntry `json:"revoked"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range doc.Revoked {
		if r.Serial == serial {
			if r.Independent {
				t.Fatalf("serial %s marked independent in state: %s", serial, data)
			}
			return
		}
	}
	t.Fatalf("state file missing revocation for %s: %s", serial, data)
}

func TestIndependentCRLPublishBeforeRenewUsesApplyCRL(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	rt, srv, addr, stateFile, chain, rootCerts := setupEnrollRuntimeForCRLApply(t, ctx, dir)
	interKey, err := pki.LoadPrivateKeyFile(filepath.Join(dir, "inter.key"))
	if err != nil {
		t.Fatal(err)
	}
	interPEM, _ := os.ReadFile(filepath.Join(dir, "inter.crt"))
	interCerts, _ := pki.ParseCertificates(interPEM)
	interCert := interCerts[0]
	plain, _, err := srv.CreateAuthKey(nil, false, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := enroll.ParseToken(srv.JoinToken(plain))
	nodeDir := filepath.Join(dir, "node")
	if _, err := enroll.Join(ctx, enroll.JoinOptions{Token: tok, Dir: nodeDir, PeerName: "crl-pub"}); err != nil {
		t.Fatal(err)
	}
	certPEM, _ := os.ReadFile(filepath.Join(nodeDir, "node.crt"))
	leaf, _ := pki.ParseCertificates(certPEM)
	serial := leaf[0].SerialNumber.String()
	signerRaw, _ := pki.LoadPrivateKeyFile(filepath.Join(nodeDir, "node.key"))
	signer, _ := signerRaw.(crypto.Signer)
	peerID, _ := pki.PeerIDFromPrivateKeyFile(filepath.Join(nodeDir, "node.key"))
	if _, err := srv.RenamePeer("crl-pub", "crl-pub-new"); err != nil {
		t.Fatal(err)
	}
	gossipIndependentCRL(t, rt, ctx, interCert, interKey, chain, serial)
	assertStateFileRevokedIndependent(t, stateFile, serial)
	if _, err := srv.UpdateGroups("crl-pub-new", []string{"db"}); err != nil {
		t.Fatal(err)
	}
	assertStateFileRevokedIndependent(t, stateFile, serial)
	client := enroll.NewRenewClient(addr, "center", rootCerts, false)
	csr, _ := pki.CreateCSR(filepath.Join(nodeDir, "node.key"), "crl-pub", nil, peerID, nil)
	req, _ := enroll.SignRenewRequest(signer, certPEM, csr, "center", time.Now())
	if _, err := client.RenewCheck(context.Background(), req); err == nil {
		t.Fatal("expected renewal rejection after local CRL publication")
	}
}

func TestRestartOwnCachedCRLLeavesSupersedeRenewable(t *testing.T) {
	ctx1, cancel1 := context.WithCancel(context.Background())
	dir := t.TempDir()
	rootCert := filepath.Join(dir, "root.crt")
	interCert := filepath.Join(dir, "inter.crt")
	interKey := filepath.Join(dir, "inter.key")
	_, srv1, _, stateFile, _, _ := setupEnrollRuntimeForCRLApply(t, ctx1, dir)
	plain, _, err := srv1.CreateAuthKey(nil, false, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := enroll.ParseToken(srv1.JoinToken(plain))
	nodeDir := filepath.Join(dir, "node")
	if _, err := enroll.Join(ctx1, enroll.JoinOptions{Token: tok, Dir: nodeDir, PeerName: "restart-grp"}); err != nil {
		t.Fatal(err)
	}
	certPEM, _ := os.ReadFile(filepath.Join(nodeDir, "node.crt"))
	leaf, _ := pki.ParseCertificates(certPEM)
	serial := leaf[0].SerialNumber.String()
	signerRaw, _ := pki.LoadPrivateKeyFile(filepath.Join(nodeDir, "node.key"))
	signer, _ := signerRaw.(crypto.Signer)
	peerID, _ := pki.PeerIDFromPrivateKeyFile(filepath.Join(nodeDir, "node.key"))
	if _, err := srv1.UpdateGroups("restart-grp", []string{"db"}); err != nil {
		t.Fatal(err)
	}
	requireCRLCacheFiles(t, dir)
	assertStateFileRevokedNotIndependent(t, stateFile, serial)
	stopEnrollServer(cancel1)

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	_, srv2, ln2, _, rootCerts := freshEnrollFromSavedState(t, dir, rootCert, interCert, interKey, stateFile)
	productionStartEnrollServer(t, ctx2, srv2, ln2)
	assertStateFileRevokedNotIndependent(t, stateFile, serial)
	addr := ln2.Addr().String()
	client := enroll.NewRenewClient(addr, "center", rootCerts, false)
	csr, _ := pki.CreateCSR(filepath.Join(nodeDir, "node.key"), "restart-grp", nil, peerID, nil)
	req, _ := enroll.SignRenewRequest(signer, certPEM, csr, "center", time.Now())
	if _, err := client.RenewCheck(context.Background(), req); err != nil {
		t.Fatalf("supersede serial should renew after restart from cached CRL and persisted state: %v", err)
	}
}

func TestRestartOwnCachedExternalCRLBeforeServeMarksIndependent(t *testing.T) {
	ctx1, cancel1 := context.WithCancel(context.Background())
	dir := t.TempDir()
	rootCert := filepath.Join(dir, "root.crt")
	interCert := filepath.Join(dir, "inter.crt")
	interKey := filepath.Join(dir, "inter.key")
	_, srv1, _, stateFile, chain, _ := setupEnrollRuntimeForCRLApply(t, ctx1, dir)
	interKeyRaw, err := pki.LoadPrivateKeyFile(interKey)
	if err != nil {
		t.Fatal(err)
	}
	interPEM, _ := os.ReadFile(interCert)
	interCerts, _ := pki.ParseCertificates(interPEM)
	interCertObj := interCerts[0]
	plain, _, err := srv1.CreateAuthKey(nil, false, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := enroll.ParseToken(srv1.JoinToken(plain))
	nodeDir := filepath.Join(dir, "node")
	if _, err := enroll.Join(ctx1, enroll.JoinOptions{Token: tok, Dir: nodeDir, PeerName: "restart-ext"}); err != nil {
		t.Fatal(err)
	}
	certPEM, _ := os.ReadFile(filepath.Join(nodeDir, "node.crt"))
	leaf, _ := pki.ParseCertificates(certPEM)
	serial := leaf[0].SerialNumber.String()
	signerRaw, _ := pki.LoadPrivateKeyFile(filepath.Join(nodeDir, "node.key"))
	signer, _ := signerRaw.(crypto.Signer)
	peerID, _ := pki.PeerIDFromPrivateKeyFile(filepath.Join(nodeDir, "node.key"))
	if _, err := srv1.RenamePeer("restart-ext", "restart-ext-new"); err != nil {
		t.Fatal(err)
	}
	requireCRLCacheFiles(t, dir)
	assertStateFileRevokedNotIndependent(t, stateFile, serial)
	stopEnrollServer(cancel1)

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	rt2, srv2, ln2, _, rootCerts := freshEnrollFromSavedState(t, dir, rootCert, interCert, interKey, stateFile)
	gossipIndependentCRL(t, rt2, ctx2, interCertObj, interKeyRaw, chain, serial)
	assertStateFileRevokedIndependent(t, stateFile, serial)
	productionStartEnrollServer(t, ctx2, srv2, ln2)
	assertStateFileRevokedIndependent(t, stateFile, serial)
	addr := ln2.Addr().String()
	client := enroll.NewRenewClient(addr, "center", rootCerts, false)
	csr, _ := pki.CreateCSR(filepath.Join(nodeDir, "node.key"), "restart-ext", nil, peerID, nil)
	req, _ := enroll.SignRenewRequest(signer, certPEM, csr, "center", time.Now())
	if _, err := client.RenewCheck(context.Background(), req); err == nil {
		t.Fatal("expected first renewal blocked after external CRL before startup publication")
	}
}

func TestIndependentCRLBlocksRenameRenewAfterLocalCRLRegenUsesApplyCRL(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	rt, srv, addr, stateFile, chain, rootCerts := setupEnrollRuntimeForCRLApply(t, ctx, dir)
	interKey, err := pki.LoadPrivateKeyFile(filepath.Join(dir, "inter.key"))
	if err != nil {
		t.Fatal(err)
	}
	interPEM, _ := os.ReadFile(filepath.Join(dir, "inter.crt"))
	interCerts, _ := pki.ParseCertificates(interPEM)
	interCert := interCerts[0]
	plain, _, err := srv.CreateAuthKey(nil, false, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := enroll.ParseToken(srv.JoinToken(plain))
	nodeDir := filepath.Join(dir, "node")
	if _, err := enroll.Join(ctx, enroll.JoinOptions{Token: tok, Dir: nodeDir, PeerName: "crl-ren"}); err != nil {
		t.Fatal(err)
	}
	certPEM, _ := os.ReadFile(filepath.Join(nodeDir, "node.crt"))
	leaf, _ := pki.ParseCertificates(certPEM)
	serial := leaf[0].SerialNumber.String()
	signerRaw, _ := pki.LoadPrivateKeyFile(filepath.Join(nodeDir, "node.key"))
	signer, _ := signerRaw.(crypto.Signer)
	peerID, _ := pki.PeerIDFromPrivateKeyFile(filepath.Join(nodeDir, "node.key"))
	if _, err := srv.RenamePeer("crl-ren", "crl-ren-new"); err != nil {
		t.Fatal(err)
	}
	gossipIndependentCRL(t, rt, ctx, interCert, interKey, chain, serial)
	assertStateFileRevokedIndependent(t, stateFile, serial)
	if _, err := srv.UpdateGroups("crl-ren-new", []string{"db"}); err != nil {
		t.Fatal(err)
	}
	assertStateFileRevokedIndependent(t, stateFile, serial)
	client := enroll.NewRenewClient(addr, "center", rootCerts, false)
	csr, _ := pki.CreateCSR(filepath.Join(nodeDir, "node.key"), "crl-ren", nil, peerID, nil)
	req, _ := enroll.SignRenewRequest(signer, certPEM, csr, "center", time.Now())
	if _, err := client.RenewCheck(context.Background(), req); err == nil {
		t.Fatal("expected renewal rejection after local CRL publication")
	}
}
