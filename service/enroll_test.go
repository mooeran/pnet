package service

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"pnet/config"
	"pnet/enroll"
	"pnet/pki"
)

// newEnrolledRuntime starts an enroll server, enrolls node1 through it and
// returns node1's started runtime plus its host security bundle.
func newEnrolledRuntime(t *testing.T, ctx context.Context) (*nodeRuntime, *hostSecurity, *config.Config) {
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
	centerCert, centerKey := filepath.Join(dir, "center.crt"), filepath.Join(dir, "center.key")
	if _, err := pki.IssueNodeCert(centerKey, centerCert, "center", []string{"ops"}, rootCert, rootKey, 30, nil); err != nil {
		t.Fatal(err)
	}
	centerCfg := &config.Config{P2P: config.P2PConfig{CAFiles: []string{rootCert}, NodeCertFile: centerCert, NodeKeyFile: centerKey}}
	centerKeyPriv, err := pki.Libp2pPrivateKeyFromFile(centerKey)
	if err != nil {
		t.Fatal(err)
	}
	centerSec, err := newHostSecurity(centerCfg, centerKeyPriv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := enroll.NewServer(enroll.ServerOptions{
		Listen: ln.Addr().String(), PublicAddr: ln.Addr().String(),
		IssuerCertFile: interCert, IssuerKeyFile: interKey,
		CAFiles: []string{rootCert}, StateFile: filepath.Join(dir, "enroll.json"),
		CertValidity: 24 * time.Hour, PendingTTL: time.Hour, MaxPending: 10,
		NamePattern: config.DefaultEnrollNamePattern, DefaultGroups: []string{"ops"},
		ServerPeerName: "center", TLSCertificate: centerSec.certs.Certificate,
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
	return runtime, sec, cfg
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
