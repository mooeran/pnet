package enroll

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pnet/config"
	"pnet/pki"
)

const (
	goldenCADir       = "testdata/golden_ca"
	goldenNodeKey     = "testdata/golden_node.key"
	goldenNotBefore   = "2024-06-01T12:00:00Z"
	goldenNotAfter    = "2034-06-01T12:00:00Z"
	goldenRootSerial  = 1001
	goldenInterSerial = 1002
)

func goldenAnchorTime() time.Time {
	t, err := time.Parse(time.RFC3339, goldenNotBefore)
	if err != nil {
		panic(err)
	}
	return t.UTC()
}

func goldenExpiryTime() time.Time {
	t, err := time.Parse(time.RFC3339, goldenNotAfter)
	if err != nil {
		panic(err)
	}
	return t.UTC()
}

func seedPriv(label string) ed25519.PrivateKey {
	sum := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(sum[:])
}

func writePKCS8Key(path string, priv ed25519.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	return writePEM(path, "PRIVATE KEY", der, 0o600)
}

func writeCert(path string, der []byte) error {
	return writePEM(path, "CERTIFICATE", der, 0o644)
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: typ, Bytes: der})
}

func issueCACert(subject string, groups []string, serial int64, self bool, parent *x509.Certificate, parentKey ed25519.PrivateKey, pub ed25519.PublicKey, priv ed25519.PrivateKey, maxPathLen int) ([]byte, error) {
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{
			CommonName:   subject,
			Organization: groups,
		},
		NotBefore:             goldenAnchorTime().Add(-5 * time.Minute),
		NotAfter:              goldenExpiryTime(),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte(subject),
	}
	if maxPathLen == 0 {
		tpl.MaxPathLen, tpl.MaxPathLenZero = 0, true
	} else if maxPathLen > 0 {
		tpl.MaxPathLen = maxPathLen
	}
	var parentTpl *x509.Certificate
	signKey := priv
	if self {
		parentTpl = tpl
	} else {
		parentTpl = parent
		signKey = parentKey
	}
	return x509.CreateCertificate(rand.Reader, tpl, parentTpl, pub, signKey)
}

func ensureGoldenTestFixtures(t *testing.T) {
	t.Helper()
	if os.Getenv("UPDATE_GOLDEN") == "" {
		if _, err := os.Stat(filepath.Join(goldenCADir, "root.crt")); err != nil {
			t.Fatalf("missing %s (run UPDATE_GOLDEN=1 go test ./enroll -run Golden)", goldenCADir)
		}
		if _, err := os.Stat(goldenNodeKey); err != nil {
			t.Fatalf("missing %s", goldenNodeKey)
		}
		return
	}
	rootKey := seedPriv("golden-enroll-root-ca-key-v1")
	interKey := seedPriv("golden-enroll-inter-ca-key-v1")
	rootDER, err := issueCACert("root", []string{"ops"}, goldenRootSerial, true, nil, nil, rootKey.Public().(ed25519.PublicKey), rootKey, -1)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	interDER, err := issueCACert("issuer", []string{"ops"}, goldenInterSerial, false, rootCert, rootKey, interKey.Public().(ed25519.PublicKey), interKey, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(goldenCADir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeCert(filepath.Join(goldenCADir, "root.crt"), rootDER); err != nil {
		t.Fatal(err)
	}
	if err := writePKCS8Key(filepath.Join(goldenCADir, "root.key"), rootKey); err != nil {
		t.Fatal(err)
	}
	if err := writeCert(filepath.Join(goldenCADir, "inter.crt"), interDER); err != nil {
		t.Fatal(err)
	}
	if err := writePKCS8Key(filepath.Join(goldenCADir, "inter.key"), interKey); err != nil {
		t.Fatal(err)
	}
	nodeKey := seedPriv("golden-enroll-node-key-v1")
	if err := writePKCS8Key(goldenNodeKey, nodeKey); err != nil {
		t.Fatal(err)
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func newDeterministicGoldenTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ensureGoldenTestFixtures(t)
	rootCert := filepath.Join(goldenCADir, "root.crt")
	interCert := filepath.Join(goldenCADir, "inter.crt")
	interKey := filepath.Join(goldenCADir, "inter.key")
	roots, rootCerts, err := pki.LoadCertPool([]string{rootCert})
	if err != nil {
		t.Fatal(err)
	}
	env := &testEnv{root: rootCerts[0], rootFile: rootCert, set: pki.NewCRLSet()}
	env.addr = "127.0.0.1:8443"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	env.addr = ln.Addr().String()
	stateDir := t.TempDir()
	env.srv, err = NewServer(ServerOptions{
		Listen:         env.addr,
		PublicAddr:     env.addr,
		IssuerCertFile: interCert,
		IssuerKeyFile:  interKey,
		CAFiles:        []string{rootCert},
		StateFile:      filepath.Join(stateDir, "enroll.json"),
		CertValidity:   20 * 365 * 24 * time.Hour,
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
	fixed := goldenAnchorTime()
	serial := big.NewInt(42424242)
	env.srv.opts.Clock = func() time.Time { return fixed }
	env.srv.opts.IssueSerial = func() *big.Int { return new(big.Int).Set(serial) }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := env.srv.Serve(ctx, ln); err != nil {
		t.Fatal(err)
	}
	return env
}

func joinGoldenNode(t *testing.T, env *testEnv, name string) (dir string, peerID string, certPEM []byte, signer crypto.Signer) {
	t.Helper()
	plain, _, err := env.srv.CreateAuthKey([]string{"ops"}, false, time.Hour, "rename")
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	if err := copyFile(goldenNodeKey, filepath.Join(dir, "node.key")); err != nil {
		t.Fatal(err)
	}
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
