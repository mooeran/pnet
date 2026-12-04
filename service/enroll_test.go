package service

import (
	"context"
	"crypto/x509"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"pnet/config"
	"pnet/enroll"
	"pnet/pki"
)

// newEnrolledRuntime starts an enroll server, enrolls node1 through it and
// returns node1's started runtime plus its host security bundle.
func newEnrolledRuntime(t *testing.T, ctx context.Context) (*nodeRuntime, *hostSecurity, *config.Config) {
	rt, sec, cfg, _, _ := newEnrolledRuntimeWithServer(t, ctx)
	return rt, sec, cfg
}

func newEnrolledRuntimeWithServer(t *testing.T, ctx context.Context) (*nodeRuntime, *hostSecurity, *config.Config, *enroll.Server, *pki.CRLSet) {
	return newEnrolledRuntimeWithServerCertValidity(t, ctx, 24*time.Hour)
}

func newEnrolledRuntimeWithServerCertValidity(t *testing.T, ctx context.Context, certValidity time.Duration) (*nodeRuntime, *hostSecurity, *config.Config, *enroll.Server, *pki.CRLSet) {
	t.Helper()
	dir := t.TempDir()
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
	srvCRLSet := pki.NewCRLSet()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := enroll.NewServer(enroll.ServerOptions{
		Listen: ln.Addr().String(), PublicAddr: ln.Addr().String(),
		IssuerCertFile: interCert, IssuerKeyFile: interKey,
		CAFiles: []string{rootCert}, StateFile: filepath.Join(dir, "enroll.json"),
		CertValidity: certValidity, PendingTTL: time.Hour, MaxPending: 10,
		NamePattern: config.DefaultEnrollNamePattern, DefaultGroups: []string{"ops"},
		ServerPeerName: "center",
		Revocations:    srvCRLSet,
		OnCRL: func(der []byte, chain []*x509.Certificate) {
			if _, err := srvCRLSet.Add(der, chain, roots); err != nil {
				t.Errorf("server OnCRL invalid: %v", err)
			}
		},
		ClientConfig: func(string, []string) ([]byte, error) { return []byte("p2p: {}\n"), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(ctx, ln); err != nil {
		t.Fatal(err)
	}
	plain, _, err := srv.CreateAuthKey(nil, false, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := enroll.ParseToken(srv.JoinToken(plain))
	if err != nil {
		t.Fatal(err)
	}
	nodeDir := filepath.Join(dir, "node1")
	if _, err := enroll.Join(ctx, enroll.JoinOptions{Token: tok, Dir: nodeDir, PeerName: "node1"}); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(filepath.Join(nodeDir, "pnet.yml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.P2P.ListenAddrs = []string{"/ip4/127.0.0.1/tcp/0"}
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
	t.Cleanup(func() { host.Close() })
	verified, err := pki.VerifyCertificate(pki.VerifyOptions{CertFile: cfg.P2P.NodeCertFile, CAFiles: cfg.P2P.CAFiles})
	if err != nil {
		t.Fatal(err)
	}
	runtime := newNodeRuntime(cfg, host, verified.Identity, verifiedPeers)
	runtime.localCerts = sec.certs
	runtime.revocations = sec.revocations
	if err := runtime.start(ctx); err != nil {
		t.Fatal(err)
	}
	return runtime, sec, cfg, srv, srvCRLSet
}

func TestRenewCertificateRejectsShorterNotAfterDespiteSupersession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const longValidity = 72 * time.Hour
	const shortValidity = time.Hour
	runtime, sec, cfg, _, _ := newEnrolledRuntimeWithServerCertValidity(t, ctx, longValidity)
	current := sec.certs.Leaf()

	workDir := filepath.Dir(filepath.Dir(cfg.P2P.NodeCertFile))
	rootCert := filepath.Join(workDir, "root.crt")
	interCert := filepath.Join(workDir, "inter.crt")
	interKey := filepath.Join(workDir, "inter.key")
	stateFile := filepath.Join(workDir, "enroll.json")
	roots, _, err := pki.LoadCertPool([]string{rootCert})
	if err != nil {
		t.Fatal(err)
	}
	shortCRL := pki.NewCRLSet()
	shortLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	shortSrv, err := enroll.NewServer(enroll.ServerOptions{
		Listen: shortLn.Addr().String(), PublicAddr: shortLn.Addr().String(),
		IssuerCertFile: interCert, IssuerKeyFile: interKey,
		CAFiles: []string{rootCert}, StateFile: stateFile,
		CertValidity: shortValidity, PendingTTL: time.Hour, MaxPending: 10,
		NamePattern: config.DefaultEnrollNamePattern, DefaultGroups: []string{"ops"},
		ServerPeerName: "center",
		Revocations:    shortCRL,
		OnCRL: func(der []byte, chain []*x509.Certificate) {
			if _, err := shortCRL.Add(der, chain, roots); err != nil {
				t.Errorf("short server OnCRL invalid: %v", err)
			}
		},
		ClientConfig: func(string, []string) ([]byte, error) { return []byte("p2p: {}\n"), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := shortSrv.Serve(ctx, shortLn); err != nil {
		t.Fatal(err)
	}
	runtime.cfg.Enroll.Server = shortLn.Addr().String()

	err = runtime.renewCertificate(ctx)
	if err == nil || !strings.Contains(err.Error(), "does not extend") {
		t.Fatalf("renewCertificate() = %v, want shorter NotAfter rejection", err)
	}
	if sec.certs.Leaf().SerialNumber.Cmp(current.SerialNumber) != 0 {
		t.Fatal("shorter renewal must not hot-swap the holder")
	}
	onDisk, err := pki.LoadCertificateFile(cfg.P2P.NodeCertFile)
	if err != nil {
		t.Fatal(err)
	}
	if onDisk[0].SerialNumber.Cmp(current.SerialNumber) != 0 {
		t.Fatal("shorter renewal must not replace node_cert_file")
	}
}

func TestRenewCertificateAllowsShorterNotAfterWhenRevoked(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const longValidity = 72 * time.Hour
	const shortValidity = time.Hour
	runtime, sec, cfg, srv, srvCRL := newEnrolledRuntimeWithServerCertValidity(t, ctx, longValidity)
	current := sec.certs.Leaf()

	if _, err := srv.UpdateGroups("node1", []string{"alpha", "beta"}); err != nil {
		t.Fatal(err)
	}
	if !srvCRL.IsRevoked(current) {
		t.Fatal("UpdateGroups must revoke the superseded certificate")
	}

	workDir := filepath.Dir(filepath.Dir(cfg.P2P.NodeCertFile))
	rootCert := filepath.Join(workDir, "root.crt")
	interCert := filepath.Join(workDir, "inter.crt")
	interKey := filepath.Join(workDir, "inter.key")
	stateFile := filepath.Join(workDir, "enroll.json")
	roots, _, err := pki.LoadCertPool([]string{rootCert})
	if err != nil {
		t.Fatal(err)
	}
	shortCRL := pki.NewCRLSet()
	shortLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	shortSrv, err := enroll.NewServer(enroll.ServerOptions{
		Listen: shortLn.Addr().String(), PublicAddr: shortLn.Addr().String(),
		IssuerCertFile: interCert, IssuerKeyFile: interKey,
		CAFiles: []string{rootCert}, StateFile: stateFile,
		CertValidity: shortValidity, PendingTTL: time.Hour, MaxPending: 10,
		NamePattern: config.DefaultEnrollNamePattern, DefaultGroups: []string{"ops"},
		ServerPeerName: "center",
		Revocations:    shortCRL,
		OnCRL: func(der []byte, chain []*x509.Certificate) {
			if _, err := shortCRL.Add(der, chain, roots); err != nil {
				t.Errorf("short server OnCRL invalid: %v", err)
			}
		},
		ClientConfig: func(string, []string) ([]byte, error) { return []byte("p2p: {}\n"), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := shortSrv.Serve(ctx, shortLn); err != nil {
		t.Fatal(err)
	}
	runtime.cfg.Enroll.Server = shortLn.Addr().String()

	if err := runtime.renewCertificate(ctx); err != nil {
		t.Fatalf("renewCertificate() = %v; want shorter cert accepted when revoked", err)
	}
	if sec.certs.Leaf().SerialNumber.Cmp(current.SerialNumber) == 0 {
		t.Fatal("renewal should install a new certificate")
	}
	if !sec.certs.Leaf().NotAfter.Before(current.NotAfter) {
		t.Fatalf("renewed NotAfter = %v, want before revoked %v", sec.certs.Leaf().NotAfter, current.NotAfter)
	}
	onDisk, err := pki.LoadCertificateFile(cfg.P2P.NodeCertFile)
	if err != nil {
		t.Fatal(err)
	}
	if onDisk[0].SerialNumber.Cmp(sec.certs.Leaf().SerialNumber) != 0 {
		t.Fatal("renewed certificate should be written to node_cert_file")
	}
}

// TestRenewCertificateHotSwapsLocalCert drives renewCertificate against a
// real enroll server and checks the new certificate is written, swapped into
// the shared holder (used by biztls/QUIC) and announced via member-sync.
func TestRenewCertificateHotSwapsLocalCert(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime, sec, cfg := newEnrolledRuntime(t, ctx)

	oldSerial := sec.certs.Leaf().SerialNumber
	oldPEM := string(sec.certs.CertPEM())
	// Certificates store NotAfter at second resolution. Wait so the renewal,
	// which uses the same validity, lands strictly later than the leaf just issued.
	time.Sleep(1100 * time.Millisecond)
	if err := runtime.renewCertificate(ctx); err != nil {
		t.Fatalf("renew: %v", err)
	}
	if sec.certs.Leaf().SerialNumber.Cmp(oldSerial) == 0 || string(sec.certs.CertPEM()) == oldPEM {
		t.Fatal("holder was not swapped to the renewed certificate")
	}
	onDisk, err := pki.LoadCertificateFile(cfg.P2P.NodeCertFile)
	if err != nil {
		t.Fatal(err)
	}
	if onDisk[0].SerialNumber.Cmp(sec.certs.Leaf().SerialNumber) != 0 {
		t.Fatal("renewed certificate was not written to node_cert_file")
	}
	if got := string(runtime.memberSyncMgr.localCertPEM()); got != string(sec.certs.CertPEM()) {
		t.Fatal("member-sync must announce the renewed certificate")
	}
}

func TestPeerNameInUse(t *testing.T) {
	r := &nodeRuntime{
		identity: pki.Identity{PeerName: "center"},
		registry: newCenterRegistry(),
		memberSyncMgr: &memberSyncManager{regCache: map[string]SignedRegistryRecord{
			"db": {Record: RegistryRecord{PeerName: "db", PeerID: "peer-db"}},
		}},
	}
	r.registry.upsert(registryRecord{PeerName: "web", PeerID: "peer-web"})
	cases := []struct {
		name, peerID string
		want         bool
	}{
		{"center", "peer-new", true},
		{"db", "peer-new", true},
		{"db", "peer-db", false},
		{"web", "peer-new", true},
		{"web", "peer-web", false},
		{"fresh", "peer-new", false},
	}
	for _, tc := range cases {
		if got := r.peerNameInUse(tc.name, tc.peerID); got != tc.want {
			t.Errorf("peerNameInUse(%s, %s) = %v, want %v", tc.name, tc.peerID, got, tc.want)
		}
	}
}

func TestCheckAndRenewCertificateAppliesGroupChangesAndFlipLive(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime, sec, cfg, srv, srvCRL := newEnrolledRuntimeWithServer(t, ctx)

	oldLeaf := sec.certs.Leaf()
	if _, err := srv.UpdateGroups("node1", []string{"ci", "dev"}); err != nil {
		t.Fatalf("UpdateGroups: %v", err)
	}
	if !srvCRL.IsRevoked(oldLeaf) {
		t.Fatal("server CRL must immediately revoke old certificate")
	}

	replaced, err := runtime.doRenewCertificateWithStatus(ctx, true, renewTimeout)
	if err != nil || !replaced {
		t.Fatalf("doRenewCertificateWithStatus(checkOnly) = (%v, %v), want (true, nil)", replaced, err)
	}
	if !reflect.DeepEqual(runtime.currentIdentity().Groups, []string{"ci", "dev"}) {
		t.Fatalf("live identity groups = %v, want [ci dev]", runtime.currentIdentity().Groups)
	}
	if sec.certs.Leaf().SerialNumber.Cmp(oldLeaf.SerialNumber) == 0 {
		t.Fatal("certholder leaf serial did not change")
	}
	if !sec.revocations.IsRevoked(oldLeaf) {
		t.Fatal("client runtime CRL set must learn revocation of superseded cert")
	}
	onDisk, err := pki.LoadCertificateFile(cfg.P2P.NodeCertFile)
	if err != nil {
		t.Fatal(err)
	}
	if onDisk[0].SerialNumber.Cmp(sec.certs.Leaf().SerialNumber) != 0 {
		t.Fatal("disk cert does not match reloaded leaf")
	}

	// Subsequent check must report up-to-date (no new certificate minted).
	replaced2, err := runtime.doRenewCertificateWithStatus(ctx, true, renewTimeout)
	if err != nil || replaced2 {
		t.Fatalf("second check = (%v, %v), want (false, nil)", replaced2, err)
	}

	// Flip groups A -> B -> A before client renews: groups match again, but leaf2 was superseded.
	leaf2 := sec.certs.Leaf()
	if _, err := srv.UpdateGroups("node1", []string{"temp"}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.UpdateGroups("node1", []string{"ci", "dev"}); err != nil {
		t.Fatal(err)
	}
	replaced3, err := runtime.doRenewCertificateWithStatus(ctx, true, renewTimeout)
	if err != nil || !replaced3 {
		t.Fatalf("flip renew check = (%v, %v), want (true, nil)", replaced3, err)
	}
	if sec.certs.Leaf().SerialNumber.Cmp(leaf2.SerialNumber) == 0 {
		t.Fatal("superseded cert after A->B->A flip was not replaced")
	}

	// Scheduled renewal (checkOnly=false) on A->B->A flip must also accept bundle.CRLs revocation.
	leaf3 := sec.certs.Leaf()
	if _, err := srv.UpdateGroups("node1", []string{"temp2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.UpdateGroups("node1", []string{"ci", "dev"}); err != nil {
		t.Fatal(err)
	}
	if err := runtime.renewCertificate(ctx); err != nil {
		t.Fatalf("scheduled renewCertificate after A->B->A flip: %v", err)
	}
	if sec.certs.Leaf().SerialNumber.Cmp(leaf3.SerialNumber) == 0 {
		t.Fatal("scheduled renewal did not replace superseded cert on flip")
	}
}

func TestStartRecoversSupersededCertAndFailsClosedWithoutEnroll(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	rootCert, rootKey := filepath.Join(dir, "root.crt"), filepath.Join(dir, "root.key")
	interCert, interKey := filepath.Join(dir, "inter.crt"), filepath.Join(dir, "inter.key")
	if _, err := pki.GenerateCA(rootCert, rootKey, "root", []string{"ops"}, 365, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.GenerateIntermediateCA(interCert, interKey, "issuer", []string{"ops"}, rootCert, rootKey, 365, 0); err != nil {
		t.Fatal(err)
	}
	centerCert, centerKey := filepath.Join(dir, "center.crt"), filepath.Join(dir, "center.key")
	if _, err := pki.IssueNodeCert(centerKey, centerCert, "center", []string{"ops", "ci"}, interCert, interKey, 365, nil); err != nil {
		t.Fatal(err)
	}
	if err := pki.AppendCertChain(centerCert, interCert); err != nil {
		t.Fatal(err)
	}

	centerCfg := &config.Config{
		P2P: config.P2PConfig{
			CAFiles:      []string{rootCert},
			NodeCertFile: centerCert,
			NodeKeyFile:  centerKey,
			ListenAddrs:  []string{"/ip4/127.0.0.1/tcp/0"},
		},
	}
	cKey, err := pki.Libp2pPrivateKeyFromFile(centerKey)
	if err != nil {
		t.Fatal(err)
	}
	cSec, err := newHostSecurity(centerCfg, cKey)
	if err != nil {
		t.Fatal(err)
	}
	cHost, cVerified, err := newHostWithSecurity(centerCfg, cKey, cSec)
	if err != nil {
		t.Fatal(err)
	}
	defer cHost.Close()
	cID, err := pki.VerifyCertificate(pki.VerifyOptions{CertFile: centerCert, CAFiles: []string{rootCert}})
	if err != nil {
		t.Fatal(err)
	}
	cRuntime := newNodeRuntime(centerCfg, cHost, cID.Identity, cVerified)
	cRuntime.localCerts = cSec.certs
	cRuntime.revocations = cSec.revocations
	if err := cRuntime.start(ctx); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	roots, _, err := pki.LoadCertPool([]string{rootCert})
	if err != nil {
		t.Fatal(err)
	}
	bootAddr := cHost.Addrs()[0].String() + "/p2p/" + cHost.ID().String()
	srv, err := enroll.NewServer(enroll.ServerOptions{
		Listen: ln.Addr().String(), PublicAddr: ln.Addr().String(),
		IssuerCertFile: interCert, IssuerKeyFile: interKey,
		CAFiles: []string{rootCert}, StateFile: filepath.Join(dir, "enroll.json"),
		CertValidity: 24 * time.Hour, PendingTTL: time.Hour, MaxPending: 10,
		NamePattern: config.DefaultEnrollNamePattern, DefaultGroups: []string{"ops"},
		ServerPeerName: "center",
		Revocations:    cSec.revocations,
		OnCRL: func(der []byte, chain []*x509.Certificate) {
			if _, err := cSec.revocations.Add(der, chain, roots); err != nil {
				t.Errorf("center CRL add failed: %v", err)
			}
		},
		ClientConfig: func(string, []string) ([]byte, error) {
			return []byte("p2p:\n  boot_addrs: [" + bootAddr + "]\n"), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(ctx, ln); err != nil {
		t.Fatal(err)
	}
	plain, _, err := srv.CreateAuthKey([]string{"ops"}, false, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := enroll.ParseToken(srv.JoinToken(plain))
	if err != nil {
		t.Fatal(err)
	}
	nodeDir := filepath.Join(dir, "node-offline")
	if _, err := enroll.Join(ctx, enroll.JoinOptions{Token: tok, Dir: nodeDir, PeerName: "node-offline"}); err != nil {
		t.Fatal(err)
	}
	// Update groups while node-offline is down; center immediately rejects old cert via CRL.
	if _, err := srv.UpdateGroups("node-offline", []string{"ci"}); err != nil {
		t.Fatal(err)
	}

	nodeCfg, err := config.Load(filepath.Join(nodeDir, "pnet.yml"))
	if err != nil {
		t.Fatal(err)
	}
	nodeCfg.P2P.ListenAddrs = []string{"/ip4/127.0.0.1/tcp/0"}
	nKey, err := pki.Libp2pPrivateKeyFromFile(nodeCfg.P2P.NodeKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	nSec, err := newHostSecurity(nodeCfg, nKey)
	if err != nil {
		t.Fatal(err)
	}
	nHost, nVerified, err := newHostWithSecurity(nodeCfg, nKey, nSec)
	if err != nil {
		t.Fatal(err)
	}
	defer nHost.Close()
	nID, err := pki.VerifyCertificate(pki.VerifyOptions{CertFile: nodeCfg.P2P.NodeCertFile, CAFiles: nodeCfg.P2P.CAFiles})
	if err != nil {
		t.Fatal(err)
	}
	nRuntime := newNodeRuntime(nodeCfg, nHost, nID.Identity, nVerified)
	nRuntime.localCerts = nSec.certs
	nRuntime.revocations = nSec.revocations
	if err := nRuntime.start(ctx); err != nil {
		t.Fatalf("enrolled node start must auto-recover superseded cert: %v", err)
	}
	if !reflect.DeepEqual(nRuntime.currentIdentity().Groups, []string{"ci"}) {
		t.Fatalf("recovered groups = %v, want [ci]", nRuntime.currentIdentity().Groups)
	}

	// Non-enrolled node revoked by CRL must still fail closed on start().
	plain2, _, err := srv.CreateAuthKey([]string{"ops"}, false, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	tok2, err := enroll.ParseToken(srv.JoinToken(plain2))
	if err != nil {
		t.Fatal(err)
	}
	noEnrollDir := filepath.Join(dir, "node-noenroll")
	if _, err := enroll.Join(ctx, enroll.JoinOptions{Token: tok2, Dir: noEnrollDir, PeerName: "node-noenroll"}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Revoke("node-noenroll"); err != nil {
		t.Fatal(err)
	}
	neCfg, err := config.Load(filepath.Join(noEnrollDir, "pnet.yml"))
	if err != nil {
		t.Fatal(err)
	}
	neCfg.P2P.ListenAddrs = []string{"/ip4/127.0.0.1/tcp/0"}
	neCfg.Enroll = config.EnrollConfig{} // disable auto-renew to simulate offline cert
	neKey, err := pki.Libp2pPrivateKeyFromFile(neCfg.P2P.NodeKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	neSec, err := newHostSecurity(neCfg, neKey)
	if err != nil {
		t.Fatal(err)
	}
	neHost, neVerified, err := newHostWithSecurity(neCfg, neKey, neSec)
	if err != nil {
		t.Fatal(err)
	}
	defer neHost.Close()
	neID, err := pki.VerifyCertificate(pki.VerifyOptions{CertFile: neCfg.P2P.NodeCertFile, CAFiles: neCfg.P2P.CAFiles})
	if err != nil {
		t.Fatal(err)
	}
	neRuntime := newNodeRuntime(neCfg, neHost, neID.Identity, neVerified)
	neRuntime.localCerts = neSec.certs
	neRuntime.revocations = neSec.revocations
	if err := neRuntime.start(ctx); err == nil {
		t.Fatal("expected revoked non-auto-renew node start to fail closed")
	}
}
