//go:build linux

package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pnet/config"
	"pnet/enroll"
	"pnet/pki"
)

func stateFileHasNodeKey(t *testing.T, path, key string) bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Nodes map[string]json.RawMessage `json:"nodes"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	_, ok := doc.Nodes[key]
	return ok
}

type saveFailAfterForwardRenamer struct {
	inner     enroll.NodeConfigRenamer
	stateFile string
}

func (w *saveFailAfterForwardRenamer) Begin(old, new string) (enroll.NodeConfigRenameHandle, bool, enroll.FileSnapshot, error) {
	sess, moved, snap, err := w.inner.Begin(old, new)
	if err != nil {
		return sess, moved, snap, err
	}
	if !moved {
		return sess, moved, snap, fmt.Errorf("test setup: expected forward config rename")
	}
	dir := filepath.Dir(w.stateFile)
	if err := os.Chmod(dir, 0o555); err != nil {
		return sess, moved, snap, err
	}
	if err := os.Chmod(w.stateFile, 0o444); err != nil {
		return sess, moved, snap, err
	}
	return sess, moved, snap, err
}

func (w *saveFailAfterForwardRenamer) Rollback(h enroll.NodeConfigRenameHandle, snap enroll.FileSnapshot) (bool, bool, error) {
	return w.inner.Rollback(h, snap)
}
func (w *saveFailAfterForwardRenamer) Commit(h enroll.NodeConfigRenameHandle) { w.inner.Commit(h) }
func (w *saveFailAfterForwardRenamer) Close(h enroll.NodeConfigRenameHandle)  { w.inner.Close(h) }
func (w *saveFailAfterForwardRenamer) LayoutDigest(h enroll.NodeConfigRenameHandle, snap enroll.FileSnapshot) enroll.RenameLayoutDigest {
	return w.inner.LayoutDigest(h, snap)
}

func TestRenamePeerReverseVerifyFailRealRenameat(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	configDir := filepath.Join(dir, "configs")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "src.yml"), []byte("good\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rt := &nodeRuntime{cfg: &config.Config{P2P: config.P2PConfig{ConfigDir: configDir}}}
	stateFile := filepath.Join(dir, "enroll.json")
	rootCert := filepath.Join(dir, "root.crt")
	rootKey := filepath.Join(dir, "root.key")
	interCert := filepath.Join(dir, "inter.crt")
	interKey := filepath.Join(dir, "inter.key")
	if _, err := pki.GenerateCA(rootCert, rootKey, "root", []string{"ops"}, 365, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.GenerateIntermediateCA(interCert, interKey, "issuer", []string{"ops"}, rootCert, rootKey, 365, 0); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvCRL := pki.NewCRLSet()
	srv, err := enroll.NewServer(enroll.ServerOptions{
		Listen: ln.Addr().String(), PublicAddr: ln.Addr().String(),
		IssuerCertFile: interCert, IssuerKeyFile: interKey,
		CAFiles: []string{rootCert}, StateFile: stateFile,
		CertValidity: 24 * time.Hour, PendingTTL: time.Hour, MaxPending: 10,
		NamePattern: config.DefaultEnrollNamePattern, DefaultGroups: []string{"ops"},
		ServerPeerName: "center", Revocations: srvCRL,
		NodeConfigRenamer: &saveFailAfterForwardRenamer{inner: rt.nodeConfigRenamer(), stateFile: stateFile},
		ClientConfig:      func(string, []string) ([]byte, error) { return []byte("p2p: {}\n"), nil },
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
	tok, _ := enroll.ParseToken(srv.JoinToken(plain))
	nodeDir := filepath.Join(dir, "node")
	if _, err := enroll.Join(ctx, enroll.JoinOptions{Token: tok, Dir: nodeDir, PeerName: "src"}); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(stateFile, 0o600)
	prev := afterReverseRenameTestHook
	afterReverseRenameTestHook = func() {
		_ = os.WriteFile(filepath.Join(configDir, "src.yml"), []byte("bad\n"), 0o600)
	}
	t.Cleanup(func() {
		afterReverseRenameTestHook = prev
		_ = os.Chmod(filepath.Dir(stateFile), 0o755)
		_ = os.Chmod(stateFile, 0o644)
		_ = os.Chmod(configDir, 0o755)
	})

	_, err = srv.RenamePeer("src", "dst")
	var pe *enroll.RenamePeerError
	if !errors.As(err, &pe) || !pe.Report.FileMoved || !pe.Report.ReverseMoved || pe.Report.RollbackFinished {
		t.Fatalf("want reverse without finished rollback: err=%v report=%+v", err, pe)
	}
	if !strings.Contains(err.Error(), "rollback_finished=false") {
		t.Fatalf("operator error: %v", err)
	}
	if stateFileHasNodeKey(t, stateFile, "dst") || !stateFileHasNodeKey(t, stateFile, "src") {
		t.Fatal("state file should remain on src after failed rename commit")
	}
}
