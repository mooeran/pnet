package service

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pnet/config"
	"pnet/enroll"
	"pnet/pki"
	"pnet/webui"
)

func startEnrollServerWithConfigDir(t *testing.T, ctx context.Context, dir, configDir string) (*enroll.Server, string, string) {
	t.Helper()
	rootCert, rootKey := filepath.Join(dir, "root.crt"), filepath.Join(dir, "root.key")
	interCert, interKey := filepath.Join(dir, "inter.crt"), filepath.Join(dir, "inter.key")
	if _, err := pki.GenerateCA(rootCert, rootKey, "root", []string{"ops"}, 365, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.GenerateIntermediateCA(interCert, interKey, "issuer", []string{"ops"}, rootCert, rootKey, 365, 0); err != nil {
		t.Fatal(err)
	}
	roots, _, err := pki.LoadCertPool([]string{rootCert})
	if err != nil {
		t.Fatal(err)
	}
	srvCRL := pki.NewCRLSet()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rt := &nodeRuntime{cfg: &config.Config{P2P: config.P2PConfig{ConfigDir: configDir}}}
	srv, err := enroll.NewServer(enroll.ServerOptions{
		Listen: ln.Addr().String(), PublicAddr: ln.Addr().String(),
		IssuerCertFile: interCert, IssuerKeyFile: interKey,
		CAFiles: []string{rootCert}, StateFile: filepath.Join(dir, "enroll.json"),
		CertValidity: 24 * time.Hour, PendingTTL: time.Hour, MaxPending: 10,
		NamePattern: config.DefaultEnrollNamePattern, DefaultGroups: []string{"ops"},
		ServerPeerName: "center", Revocations: srvCRL,
		NodeConfigRenamer: rt.nodeConfigRenamer(),
		OnCRL: func(der []byte, chain []*x509.Certificate) {
			_, _ = srvCRL.Add(der, chain, roots)
		},
		ClientConfig: func(string, []string) ([]byte, error) { return []byte("p2p: {}\n"), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(ctx, ln); err != nil {
		t.Fatal(err)
	}
	interPEM, err := os.ReadFile(interCert)
	if err != nil {
		t.Fatal(err)
	}
	return srv, ln.Addr().String(), string(interPEM)
}

func TestRenamePeerSaveFailsReportsFileRollback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	configDir := filepath.Join(dir, "configs")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "src.yml"), []byte("seed: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, _, _ := startEnrollServerWithConfigDir(t, ctx, dir, configDir)
	plain, _, err := srv.CreateAuthKey(nil, false, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := enroll.ParseToken(srv.JoinToken(plain))
	if err != nil {
		t.Fatal(err)
	}
	nodeDir := filepath.Join(dir, "node")
	if _, err := enroll.Join(ctx, enroll.JoinOptions{Token: tok, Dir: nodeDir, PeerName: "src"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	_, err = srv.RenamePeer("src", "dst")
	var re *enroll.RenamePeerError
	if !errors.As(err, &re) {
		t.Fatalf("want RenamePeerError, got %T %v", err, err)
	}
	if !re.Report.FileMoved || !re.Report.ReverseMoved || !re.Report.RollbackFinished {
		t.Fatalf("report = %+v", re.Report)
	}
	if !strings.Contains(err.Error(), "file_moved=true") {
		t.Fatalf("error missing diagnostics: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "src.yml"))
	if err != nil || string(data) != "seed: 1\n" {
		t.Fatalf("src.yml after rollback: %q err=%v", data, err)
	}
}

func TestDoRenewRenameAuthorizationUpdatesIdentity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime, _, cfg, srv, _ := newEnrolledRuntimeWithServer(t, ctx)
	beforeID := runtime.currentIdentity()
	if _, err := srv.RenamePeer("node1", "node1-new"); err != nil {
		t.Fatal(err)
	}
	replaced, err := runtime.doRenewCertificateWithStatus(ctx, false, renewTimeout)
	if err != nil || !replaced {
		t.Fatalf("renew after rename: replaced=%v err=%v", replaced, err)
	}
	afterID := runtime.currentIdentity()
	if afterID.PeerName != "node1-new" || afterID.PeerID != beforeID.PeerID {
		t.Fatalf("identity = %+v want peername node1-new", afterID)
	}
	onDisk, err := pki.VerifyCertificate(pki.VerifyOptions{CertFile: cfg.P2P.NodeCertFile, CAFiles: cfg.P2P.CAFiles})
	if err != nil {
		t.Fatal(err)
	}
	if onDisk.Identity.PeerName != "node1-new" {
		t.Fatalf("disk peername = %q", onDisk.Identity.PeerName)
	}
}

func TestDoRenewRejectsBadBundleThroughRenewalPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	ctxSrv, cancelSrv := context.WithCancel(context.Background())
	defer cancelSrv()
	srv, addr, signerPEM := startEnrollServerWithConfigDir(t, ctxSrv, dir, "")
	issuerKey, err := pki.LoadPrivateKeyFile(filepath.Join(dir, "inter.key"))
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := srv.CreateAuthKey(nil, false, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := enroll.ParseToken(srv.JoinToken(plain))
	nodeDir := filepath.Join(dir, "n1")
	if _, err := enroll.Join(ctx, enroll.JoinOptions{Token: tok, Dir: nodeDir, PeerName: "node1"}); err != nil {
		t.Fatal(err)
	}
	cfg, _ := config.Load(filepath.Join(nodeDir, "pnet.yml"))
	key, _ := pki.Libp2pPrivateKeyFromFile(cfg.P2P.NodeKeyFile)
	sec, _ := newHostSecurity(cfg, key)
	host, verifiedPeers, _ := newHostWithSecurity(cfg, key, sec)
	t.Cleanup(func() { host.Close() })
	verified, _ := pki.VerifyCertificate(pki.VerifyOptions{CertFile: cfg.P2P.NodeCertFile, CAFiles: cfg.P2P.CAFiles})
	runtime := newNodeRuntime(cfg, host, verified.Identity, verifiedPeers)
	runtime.localCerts = sec.certs
	runtime.cfg.Enroll.Server = addr
	beforePEM := append([]byte(nil), sec.certs.CertPEM()...)
	beforeID := runtime.currentIdentity()

	if _, err := srv.RenamePeer("node1", "node1-new"); err != nil {
		t.Fatal(err)
	}
	roots, rootCerts, _ := pki.LoadCertPool(cfg.P2P.CAFiles)
	client := enroll.NewRenewClient(addr, "center", rootCerts, false)
	rawKey, _ := pki.LoadPrivateKeyFile(cfg.P2P.NodeKeyFile)
	csr, _ := pki.CreateCSR(cfg.P2P.NodeKeyFile, "node1", nil, beforeID.PeerID, nil)
	req, _ := enroll.SignRenewRequest(rawKey.(crypto.Signer), sec.certs.CertPEM(), csr, "center", time.Now())
	good, err := client.RenewCheck(ctx, req)
	if err != nil || good == nil {
		t.Fatal(err)
	}
	bad := *good
	bad.RenameFromSerial = "not-the-leaf-serial"
	if err := enroll.AttachBundleSignature(&bad, issuerKey.(ed25519.PrivateKey)); err != nil {
		t.Fatal(err)
	}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req enroll.RenewRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		raw, err := enroll.MarshalSignedRenewResponse(&bad, issuerKey.(ed25519.PrivateKey), signerPEM, req.Timestamp)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	defer fake.Close()
	runtime.cfg.Enroll.Server = strings.TrimPrefix(fake.URL, "http://")
	_, err = runtime.doRenewCertificateWithStatus(ctx, false, renewTimeout)
	if err == nil {
		t.Fatal("expected rejection")
	}
	onDisk, err := os.ReadFile(cfg.P2P.NodeCertFile)
	if err != nil || string(onDisk) != string(beforePEM) {
		t.Fatalf("disk cert changed: err=%v", err)
	}
	if runtime.currentIdentity().PeerName != beforeID.PeerName {
		t.Fatal("identity changed")
	}
	_ = roots
}

func TestDoRenewRejectsMissingRenameAuthorizationFields(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime, cfg, _, issuerKey, addr, beforePEM, rawKey, signerPEM := renewAfterRenameHarness(t, ctx)
	beforeName := runtime.currentIdentity().PeerName
	client := enroll.NewRenewClient(addr, "center", mustRootPool(t, cfg), false)
	csr, _ := pki.CreateCSR(cfg.P2P.NodeKeyFile, "node1", nil, runtime.currentIdentity().PeerID, nil)
	req, _ := enroll.SignRenewRequest(rawKey, runtime.localCerts.CertPEM(), csr, "center", time.Now())
	good, err := client.RenewCheck(ctx, req)
	if err != nil || good == nil {
		t.Fatal(err)
	}
	bad := *good
	bad.RenameFromPeerName = ""
	bad.RenameFromSerial = ""
	if err := enroll.AttachBundleSignature(&bad, issuerKey); err != nil {
		t.Fatal(err)
	}
	injectFakeRenewServer(t, runtime, issuerKey, signerPEM, &bad)
	if _, err := runtime.doRenewCertificateWithStatus(ctx, false, renewTimeout); err == nil {
		t.Fatal("expected rejection")
	}
	assertRenewDiskIdentityUnchanged(t, cfg, runtime, beforePEM, beforeName)
}

func renewAfterRenameHarness(t *testing.T, ctx context.Context) (*nodeRuntime, *config.Config, *enroll.Server, ed25519.PrivateKey, string, []byte, crypto.Signer, string) {
	t.Helper()
	dir := t.TempDir()
	ctxSrv, cancelSrv := context.WithCancel(context.Background())
	t.Cleanup(cancelSrv)
	srv, addr, signerPEM := startEnrollServerWithConfigDir(t, ctxSrv, dir, "")
	issuerKey, err := pki.LoadPrivateKeyFile(filepath.Join(dir, "inter.key"))
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := srv.CreateAuthKey(nil, false, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := enroll.ParseToken(srv.JoinToken(plain))
	nodeDir := filepath.Join(dir, "n1")
	if _, err := enroll.Join(ctx, enroll.JoinOptions{Token: tok, Dir: nodeDir, PeerName: "node1"}); err != nil {
		t.Fatal(err)
	}
	cfg, _ := config.Load(filepath.Join(nodeDir, "pnet.yml"))
	key, _ := pki.Libp2pPrivateKeyFromFile(cfg.P2P.NodeKeyFile)
	sec, _ := newHostSecurity(cfg, key)
	host, verifiedPeers, _ := newHostWithSecurity(cfg, key, sec)
	t.Cleanup(func() { host.Close() })
	verified, _ := pki.VerifyCertificate(pki.VerifyOptions{CertFile: cfg.P2P.NodeCertFile, CAFiles: cfg.P2P.CAFiles})
	runtime := newNodeRuntime(cfg, host, verified.Identity, verifiedPeers)
	runtime.localCerts = sec.certs
	runtime.cfg.Enroll.Server = addr
	beforePEM := append([]byte(nil), sec.certs.CertPEM()...)
	if _, err := srv.RenamePeer("node1", "node1-new"); err != nil {
		t.Fatal(err)
	}
	rawKey, _ := pki.LoadPrivateKeyFile(cfg.P2P.NodeKeyFile)
	signer, ok := rawKey.(crypto.Signer)
	if !ok {
		t.Fatal("node key cannot sign")
	}
	return runtime, cfg, srv, issuerKey.(ed25519.PrivateKey), addr, beforePEM, signer, signerPEM
}

func mustRootPool(t *testing.T, cfg *config.Config) []*x509.Certificate {
	_, roots, err := pki.LoadCertPool(cfg.P2P.CAFiles)
	if err != nil {
		t.Fatal(err)
	}
	return roots
}

func injectFakeRenewServer(t *testing.T, runtime *nodeRuntime, issuerKey ed25519.PrivateKey, signerPEM string, bundle *enroll.Bundle) {
	t.Helper()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req enroll.RenewRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		raw, err := enroll.MarshalSignedRenewResponse(bundle, issuerKey, signerPEM, req.Timestamp)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	t.Cleanup(fake.Close)
	runtime.cfg.Enroll.Server = strings.TrimPrefix(fake.URL, "http://")
}

func TestDoRenewRejectsSplitAThroughRenewalPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime, cfg, _, issuerKey, _, beforePEM, _, signerPEM := renewAfterRenameHarness(t, ctx)
	beforeName := runtime.currentIdentity().PeerName
	good := fetchRenameBundle(t, ctx, runtime, cfg)
	bad := *good
	bad.PeerName = "node1"
	if err := enroll.AttachBundleSignature(&bad, issuerKey); err != nil {
		t.Fatal(err)
	}
	injectFakeRenewServer(t, runtime, issuerKey, signerPEM, &bad)
	if _, err := runtime.doRenewCertificateWithStatus(ctx, false, renewTimeout); err == nil {
		t.Fatal("split A accepted")
	}
	assertRenewDiskIdentityUnchanged(t, cfg, runtime, beforePEM, beforeName)
}

func TestDoRenewRejectsSplitCThroughRenewalPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime, cfg, _, issuerKey, _, beforePEM, _, signerPEM := renewAfterRenameHarness(t, ctx)
	beforeName := runtime.currentIdentity().PeerName
	good := fetchRenameBundle(t, ctx, runtime, cfg)
	bad := *good
	bad.PeerName = "node1-new"
	bad.RenameFromPeerName = ""
	bad.RenameFromSerial = ""
	chain, _ := pki.ParseCertificates([]byte(good.CertPEM))
	if len(chain) < 2 {
		t.Fatal("missing chain")
	}
	beforeLeaf, _ := pki.ParseCertificates(beforePEM)
	if len(beforeLeaf) == 0 {
		t.Fatal("missing before leaf")
	}
	bad.CertPEM = string(pki.EncodeCertsPEM(beforeLeaf[0], chain[1]))
	if err := enroll.AttachBundleSignature(&bad, issuerKey); err != nil {
		t.Fatal(err)
	}
	injectFakeRenewServer(t, runtime, issuerKey, signerPEM, &bad)
	if _, err := runtime.doRenewCertificateWithStatus(ctx, false, renewTimeout); err == nil {
		t.Fatal("split C accepted")
	}
	assertRenewDiskIdentityUnchanged(t, cfg, runtime, beforePEM, beforeName)
}

func TestDoRenewRejectsSplitBThroughRenewalPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime, cfg, _, issuerKey, _, beforePEM, _, signerPEM := renewAfterRenameHarness(t, ctx)
	beforeName := runtime.currentIdentity().PeerName
	good := fetchRenameBundle(t, ctx, runtime, cfg)
	bad := *good
	leaves, _ := pki.ParseCertificates([]byte(good.CertPEM))
	leaf := leaves[0]
	issuer, _ := pki.ParseCertificates([]byte(good.CertPEM))
	var issuerLeaf *x509.Certificate
	if len(issuer) > 1 {
		issuerLeaf = issuer[1]
	}
	id := pki.ExtractIdentity(leaf)
	tpl := &x509.Certificate{
		SerialNumber: leaf.SerialNumber,
		Subject:      pkix.Name{CommonName: "wrong-dn", Organization: leaf.Subject.Organization},
		NotBefore:    leaf.NotBefore, NotAfter: leaf.NotAfter,
		KeyUsage: leaf.KeyUsage, ExtKeyUsage: leaf.ExtKeyUsage,
		ExtraExtensions: []pkix.Extension{
			{Id: pki.OIDPeerName, Value: []byte(id.PeerName)},
			{Id: pki.OIDPeerID, Value: []byte(id.PeerID)},
		},
	}
	if issuerLeaf == nil {
		t.Fatal("missing issuer in bundle chain")
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, issuerLeaf, leaf.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	bad.CertPEM = string(pki.EncodeCertsPEM(mustLeaf(der), issuerLeaf))
	if err := enroll.AttachBundleSignature(&bad, issuerKey); err != nil {
		t.Fatal(err)
	}
	injectFakeRenewServer(t, runtime, issuerKey, signerPEM, &bad)
	if _, err := runtime.doRenewCertificateWithStatus(ctx, false, renewTimeout); err == nil {
		t.Fatal("split B accepted")
	}
	assertRenewDiskIdentityUnchanged(t, cfg, runtime, beforePEM, beforeName)
}

func TestDoRenewRejectsMissingPeerIDExtensionThroughRenewalPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime, cfg, _, issuerKey, _, beforePEM, _, signerPEM := renewAfterRenameHarness(t, ctx)
	beforeName := runtime.currentIdentity().PeerName
	good := fetchRenameBundle(t, ctx, runtime, cfg)
	bad := *good
	leaves, _ := pki.ParseCertificates([]byte(good.CertPEM))
	leaf := leaves[0]
	chain, _ := pki.ParseCertificates([]byte(good.CertPEM))
	if len(chain) < 2 {
		t.Fatal("missing issuer")
	}
	id := pki.ExtractIdentity(leaf)
	tpl := &x509.Certificate{
		SerialNumber: leaf.SerialNumber,
		Subject:      pkix.Name{CommonName: id.PeerName, Organization: leaf.Subject.Organization},
		NotBefore:    leaf.NotBefore, NotAfter: leaf.NotAfter,
		KeyUsage: leaf.KeyUsage, ExtKeyUsage: leaf.ExtKeyUsage,
		ExtraExtensions: []pkix.Extension{
			{Id: pki.OIDPeerName, Value: []byte(id.PeerName)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, chain[1], leaf.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	bad.CertPEM = string(pki.EncodeCertsPEM(mustLeaf(der), chain[1]))
	if err := enroll.AttachBundleSignature(&bad, issuerKey); err != nil {
		t.Fatal(err)
	}
	injectFakeRenewServer(t, runtime, issuerKey, signerPEM, &bad)
	if _, err := runtime.doRenewCertificateWithStatus(ctx, false, renewTimeout); err == nil {
		t.Fatal("missing peerid extension accepted")
	}
	assertRenewDiskIdentityUnchanged(t, cfg, runtime, beforePEM, beforeName)
}

func mustLeaf(der []byte) *x509.Certificate {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return c
}

func TestDoRenewRejectsWrongPublicKeyThroughRenewalPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime, cfg, srv, issuerKey, _, beforePEM, _, signerPEM := renewAfterRenameHarness(t, ctx)
	beforeName := runtime.currentIdentity().PeerName
	good := fetchRenameBundle(t, ctx, runtime, cfg)
	plain, _, _ := srv.CreateAuthKey(nil, false, time.Hour, "")
	tok, _ := enroll.ParseToken(srv.JoinToken(plain))
	otherDir := t.TempDir()
	if _, err := enroll.Join(ctx, enroll.JoinOptions{Token: tok, Dir: otherDir, PeerName: "other-node"}); err != nil {
		t.Fatal(err)
	}
	otherKey := filepath.Join(otherDir, "node.key")
	chain, _ := pki.ParseCertificates([]byte(good.CertPEM))
	if len(chain) < 2 {
		t.Fatal("missing issuer")
	}
	goodLeaf := chain[0]
	id := pki.ExtractIdentity(goodLeaf)
	otherSigner, err := pki.LoadPrivateKeyFile(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	signer, ok := otherSigner.(crypto.Signer)
	if !ok {
		t.Fatal("other key cannot sign")
	}
	otherPub := signer.Public()
	tpl := &x509.Certificate{
		SerialNumber: goodLeaf.SerialNumber,
		Subject:      pkix.Name{CommonName: id.PeerName, Organization: goodLeaf.Subject.Organization},
		NotBefore:    goodLeaf.NotBefore, NotAfter: goodLeaf.NotAfter,
		KeyUsage: goodLeaf.KeyUsage, ExtKeyUsage: goodLeaf.ExtKeyUsage,
		ExtraExtensions: []pkix.Extension{
			{Id: pki.OIDPeerName, Value: []byte(id.PeerName)},
			{Id: pki.OIDPeerID, Value: []byte(id.PeerID)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, chain[1], otherPub, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	bad := *good
	bad.CertPEM = string(pki.EncodeCertsPEM(leaf, chain[1]))
	if err := enroll.AttachBundleSignature(&bad, issuerKey); err != nil {
		t.Fatal(err)
	}
	injectFakeRenewServer(t, runtime, issuerKey, signerPEM, &bad)
	if _, err := runtime.doRenewCertificateWithStatus(ctx, false, renewTimeout); err == nil {
		t.Fatal("wrong public key accepted")
	}
	assertRenewDiskIdentityUnchanged(t, cfg, runtime, beforePEM, beforeName)
}

func fetchRenameBundle(t *testing.T, ctx context.Context, runtime *nodeRuntime, cfg *config.Config) *enroll.Bundle {
	t.Helper()
	client := enroll.NewRenewClient(runtime.cfg.Enroll.Server, "center", mustRootPool(t, cfg), false)
	rawKey, _ := pki.LoadPrivateKeyFile(cfg.P2P.NodeKeyFile)
	csr, _ := pki.CreateCSR(cfg.P2P.NodeKeyFile, "node1", nil, runtime.currentIdentity().PeerID, nil)
	req, _ := enroll.SignRenewRequest(rawKey.(crypto.Signer), runtime.localCerts.CertPEM(), csr, "center", time.Now())
	good, err := client.RenewCheck(ctx, req)
	if err != nil || good == nil {
		t.Fatal(err)
	}
	return good
}

func assertRenewDiskIdentityUnchanged(t *testing.T, cfg *config.Config, runtime *nodeRuntime, beforePEM []byte, beforeName string) {
	t.Helper()
	onDisk, err := os.ReadFile(cfg.P2P.NodeCertFile)
	if err != nil || string(onDisk) != string(beforePEM) {
		t.Fatalf("disk cert changed")
	}
	if runtime.currentIdentity().PeerName != beforeName {
		t.Fatalf("identity = %q", runtime.currentIdentity().PeerName)
	}
}

func TestConfigStoreWriteBlocksConfigRenameBegin(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hold.yml"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	rt := &nodeRuntime{cfg: &config.Config{P2P: config.P2PConfig{ConfigDir: dir}}}
	store := &webui.ConfigStore{
		ConfigDir: dir,
		NodeYAMLLock: func() func() {
			rt.configNodeYAMLMu.Lock()
			return rt.configNodeYAMLMu.Unlock
		},
	}
	store.HasConfigAdmin = true
	store.OnNodeChanged = func(context.Context, string) error {
		time.Sleep(250 * time.Millisecond)
		return nil
	}
	ren := rt.nodeConfigRenamer().(*nodeConfigRenamer)
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		_, _ = store.Write(context.Background(), "node", "hold", "p2p: {}\n")
	}()
	time.Sleep(20 * time.Millisecond)
	beginAt := time.Now()
	sess, moved, _, err := ren.Begin("hold", "renamed")
	if err != nil || !moved {
		t.Fatalf("Begin: moved=%v err=%v", moved, err)
	}
	if time.Since(beginAt) < 200*time.Millisecond {
		t.Fatal("rename should wait for ConfigStore writer lease")
	}
	ren.Close(sess)
	<-writeDone
}

func TestRenameE2EThreeNodeControlLeafObserver(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	configDir := filepath.Join(dir, "configs")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srv, enrollAddr, _ := startEnrollServerWithConfigDir(t, ctx, dir, configDir)
	rootCert := filepath.Join(dir, "root.crt")
	rootKey := filepath.Join(dir, "root.key")
	control := startControlMeshNodeWithCA(t, ctx, dir, rootCert, rootKey)
	defer control.host.Close()
	caFiles := []string{rootCert}
	leaf := joinMeshPeerRuntime(t, ctx, srv, control, enrollAddr, "node1")
	defer leaf.host.Close()
	observer := joinMeshPeerRuntime(t, ctx, srv, control, enrollAddr, "observer")
	defer observer.host.Close()
	const wantYAML = "p2p: {}\n"
	if err := os.WriteFile(filepath.Join(configDir, "node1.yml"), []byte(wantYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	pid := leaf.currentIdentity().PeerID
	if _, err := srv.RenamePeer("node1", "renamed-node"); err != nil {
		t.Fatal(err)
	}
	stateData, err := os.ReadFile(filepath.Join(dir, "enroll.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stateDoc struct {
		Nodes map[string]json.RawMessage `json:"nodes"`
	}
	if err := json.Unmarshal(stateData, &stateDoc); err != nil {
		t.Fatal(err)
	}
	if stateDoc.Nodes["renamed-node"] == nil || stateDoc.Nodes["node1"] != nil {
		t.Fatalf("state nodes keys = %v", stateDoc.Nodes)
	}
	renamedYAML, err := os.ReadFile(filepath.Join(configDir, "renamed-node.yml"))
	if err != nil {
		t.Fatalf("config yaml missing: %v", err)
	}
	if string(renamedYAML) != wantYAML {
		t.Fatalf("renamed yaml = %q want %q", renamedYAML, wantYAML)
	}
	if _, err := os.Stat(filepath.Join(configDir, "node1.yml")); !os.IsNotExist(err) {
		t.Fatalf("old yaml should be gone: %v", err)
	}
	if _, err := leaf.doRenewCertificateWithStatus(ctx, false, renewTimeout); err != nil {
		t.Fatal(err)
	}
	onDisk, err := pki.VerifyCertificate(pki.VerifyOptions{CertFile: leaf.cfg.P2P.NodeCertFile, CAFiles: caFiles})
	if err != nil || onDisk.Identity.PeerName != "renamed-node" || onDisk.Identity.PeerID != pid {
		t.Fatalf("disk cert = %+v err=%v", onDisk.Identity, err)
	}
	if leaf.currentIdentity().PeerName != "renamed-node" {
		t.Fatalf("runtime identity = %+v", leaf.currentIdentity())
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		resolved, err := observer.resolvePeer(ctx, "renamed-node")
		if err == nil && resolved.Found && resolved.PeerID == pid {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("observer did not resolve renamed-node to %s", pid)
}

func startControlMeshNodeWithCA(t *testing.T, ctx context.Context, dir, caCert, caKey string) *nodeRuntime {
	t.Helper()
	certFile := filepath.Join(dir, "control.crt")
	keyFile := filepath.Join(dir, "control.key")
	if _, err := pki.IssueNodeCert(keyFile, certFile, "control", []string{"ops"}, caCert, caKey, 1, nil); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{caCert},
			NodeCertFile: certFile,
			NodeKeyFile:  keyFile,
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
		},
	}
	key, err := pki.Libp2pPrivateKeyFromFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	sec, err := newHostSecurity(cfg, key)
	if err != nil {
		t.Fatal(err)
	}
	host, verifiedPeers, err := newHostWithSecurity(cfg, key, sec)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := pki.VerifyCertificate(pki.VerifyOptions{CertFile: certFile, CAFiles: cfg.P2P.CAFiles})
	if err != nil {
		t.Fatal(err)
	}
	rt := newNodeRuntime(cfg, host, verified.Identity, verifiedPeers)
	rt.localCerts = sec.certs
	rt.revocations = sec.revocations
	if err := rt.start(ctx); err != nil {
		t.Fatal(err)
	}
	return rt
}

func joinMeshPeerRuntime(t *testing.T, ctx context.Context, srv *enroll.Server, control *nodeRuntime, enrollAddr, peerName string) *nodeRuntime {
	t.Helper()
	return startJoinedPeerRuntime(t, ctx, srv, control, &config.Config{Enroll: config.EnrollConfig{Server: enrollAddr}}, peerName)
}

func startJoinedPeerRuntime(t *testing.T, ctx context.Context, srv *enroll.Server, upstream *nodeRuntime, upstreamCfg *config.Config, peerName string) *nodeRuntime {
	t.Helper()
	plain, _, err := srv.CreateAuthKey(nil, false, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := enroll.ParseToken(srv.JoinToken(plain))
	if err != nil {
		t.Fatal(err)
	}
	peerDir := t.TempDir()
	if _, err := enroll.Join(ctx, enroll.JoinOptions{Token: tok, Dir: peerDir, PeerName: peerName}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(filepath.Join(peerDir, "pnet.yml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.P2P.ListenAddrs = []string{"/ip4/127.0.0.1/tcp/0"}
	addrs := upstream.host.Addrs()
	if len(addrs) == 0 {
		t.Fatal("upstream has no addresses")
	}
	cfg.P2P.BootAddrs = []string{fmt.Sprintf("%s/p2p/%s", addrs[0], upstream.host.ID())}
	if upstreamCfg != nil && upstreamCfg.Enroll.Server != "" {
		cfg.Enroll.Server = upstreamCfg.Enroll.Server
	}
	key, err := pki.Libp2pPrivateKeyFromFile(cfg.P2P.NodeKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	sec, err := newHostSecurity(cfg, key)
	if err != nil {
		t.Fatal(err)
	}
	host, verifiedPeers, err := newHostWithSecurity(cfg, key, sec)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := pki.VerifyCertificate(pki.VerifyOptions{CertFile: cfg.P2P.NodeCertFile, CAFiles: cfg.P2P.CAFiles})
	if err != nil {
		host.Close()
		t.Fatal(err)
	}
	rt := newNodeRuntime(cfg, host, verified.Identity, verifiedPeers)
	rt.localCerts = sec.certs
	rt.revocations = sec.revocations
	if err := rt.start(ctx); err != nil {
		host.Close()
		t.Fatal(err)
	}
	return rt
}
