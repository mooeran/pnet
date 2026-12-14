package enroll

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"pnet/pki"
)

const goldenEnrollNonce = 42424242

func newDeterministicTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newDeterministicGoldenTestEnv(t)
}

func assertGoldenBytes(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden %s: %v (run UPDATE_GOLDEN=1 go test ./enroll -run Golden)", name, err)
	}
	if string(got) != string(want) {
		t.Fatalf("golden %s mismatch\nwant %q\ngot  %q", name, want, got)
	}
}

func goldenApprovedJoinHTTP(t *testing.T, env *testEnv, peerName string) ([]byte, *Bundle) {
	t.Helper()
	plain, _, err := env.srv.CreateAuthKey([]string{"ops"}, false, env.srv.opts.PendingTTL, "golden")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := copyFile(goldenNodeKey, filepath.Join(dir, "node.key")); err != nil {
		t.Fatal(err)
	}
	peerID, err := pki.PeerIDFromPrivateKeyFile(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := pki.CreateCSR(filepath.Join(dir, "node.key"), peerName, nil, peerID, nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ParseToken(env.srv.JoinToken(plain))
	if err != nil {
		t.Fatal(err)
	}
	client := NewJoinClient(tok)
	client.SetEnrollNonce(goldenEnrollNonce)
	transport, envSigned, err := client.doSignedResponse(context.Background(), http.MethodPost, PathEnroll, "", EnrollRequest{
		CSRPEM: string(csrPEM), AuthKey: plain, Hostname: peerName, OS: "linux", Nonce: goldenEnrollNonce,
	}, purposeEnroll, goldenEnrollNonce)
	if err != nil {
		t.Fatal(err)
	}
	var resp EnrollResponse
	if err := json.Unmarshal(envSigned.Body, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Bundle == nil {
		t.Fatal("missing bundle")
	}
	return transport, resp.Bundle
}

func TestJoinOrdinaryBundleGoldenBytes(t *testing.T) {
	env := newDeterministicTestEnv(t)
	transport, bundle := goldenApprovedJoinHTTP(t, env, "join-golden")
	payload, err := bundlePayload(bundle)
	if err != nil {
		t.Fatal(err)
	}
	assertGoldenBytes(t, "join_ordinary_bundle_payload.json", payload)
	assertGoldenBytes(t, "join_ordinary_bundle_transport.json", transport)
}

func TestPostRenameOrdinaryBundleGoldenBytesDeterministic(t *testing.T) {
	env := newDeterministicTestEnv(t)
	dir, peerID, certPEM, signer := joinGoldenNode(t, env, "golden-renew")
	if _, err := env.srv.RenamePeer("golden-renew", "golden-new"); err != nil {
		t.Fatal(err)
	}
	client := NewRenewClient(env.addr, "center", []*x509.Certificate{env.root}, false)
	bRename, err := client.Renew(context.Background(), renewReqAt(t, dir, "golden-renew", peerID, signer, certPEM, env.srv.now()))
	if err != nil {
		t.Fatal(err)
	}
	if bRename.RenameFromPeerName == "" {
		t.Fatal("expected rename authorization on first renew")
	}
	if err := os.WriteFile(filepath.Join(dir, "node.crt"), []byte(bRename.CertPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	at := env.srv.now()
	req := renewReqAt(t, dir, "golden-new", peerID, signer, []byte(bRename.CertPEM), at)
	transport, envSigned, err := client.doSignedResponse(context.Background(), http.MethodPost, PathRenew, "", req, purposeRenew, req.Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	var renewResp RenewResponse
	if err := json.Unmarshal(envSigned.Body, &renewResp); err != nil {
		t.Fatal(err)
	}
	if renewResp.Bundle == nil {
		t.Fatal("missing bundle")
	}
	payload, err := bundlePayload(renewResp.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	assertGoldenBytes(t, "post_rename_ordinary_bundle_payload.json", payload)
	assertGoldenBytes(t, "post_rename_ordinary_bundle_transport.json", transport)
}
