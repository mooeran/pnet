package enroll

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testConfigRenamer struct {
	dir           string
	afterBegin    func()
	afterReverse  func(dir, oldName string)
}

type testRenameSess struct {
	dir   string
	old   string
	new   string
	moved bool
	snap  FileSnapshot
}

func (t *testConfigRenamer) Begin(old, new string) (NodeConfigRenameHandle, bool, FileSnapshot, error) {
	oldF := filepath.Join(t.dir, old+".yml")
	newF := filepath.Join(t.dir, new+".yml")
	if _, err := os.Stat(newF); err == nil {
		return nil, false, FileSnapshot{}, fmt.Errorf("%w: target config exists", ErrConflict)
	}
	data, err := os.ReadFile(oldF)
	if err != nil {
		if os.IsNotExist(err) {
			if t.afterBegin != nil {
				t.afterBegin()
			}
			return &testRenameSess{dir: t.dir, old: old, new: new}, false, FileSnapshot{}, nil
		}
		return nil, false, FileSnapshot{}, err
	}
	sum := sha256.Sum256(data)
	snap := FileSnapshot{Size: int64(len(data)), SHA256: sum[:]}
	if err := os.Rename(oldF, newF); err != nil {
		return nil, false, FileSnapshot{}, err
	}
	if t.afterBegin != nil {
		t.afterBegin()
	}
	return &testRenameSess{dir: t.dir, old: old, new: new, moved: true, snap: snap}, true, snap, nil
}

func (t *testConfigRenamer) Rollback(handle NodeConfigRenameHandle, snap FileSnapshot) (bool, bool, error) {
	sess, ok := handle.(*testRenameSess)
	if !ok || sess == nil || !sess.moved {
		return false, false, nil
	}
	oldF := filepath.Join(sess.dir, sess.old+".yml")
	newF := filepath.Join(sess.dir, sess.new+".yml")
	if _, err := os.Stat(oldF); err == nil {
		return false, false, nil
	}
	if err := os.Rename(newF, oldF); err != nil {
		return false, false, err
	}
	if t.afterReverse != nil {
		t.afterReverse(t.dir, sess.old)
	}
	data, err := os.ReadFile(oldF)
	if err != nil {
		return true, false, err
	}
	got := sha256.Sum256(data)
	if int64(len(data)) != snap.Size || string(got[:]) != string(snap.SHA256) {
		return true, false, nil
	}
	return true, true, nil
}

func (t *testConfigRenamer) Commit(NodeConfigRenameHandle) {}
func (t *testConfigRenamer) Close(NodeConfigRenameHandle)   {}

func (t *testConfigRenamer) LayoutDigest(handle NodeConfigRenameHandle, _ FileSnapshot) RenameLayoutDigest {
	sess, _ := handle.(*testRenameSess)
	if sess == nil {
		return RenameLayoutDigest{}
	}
	var d RenameLayoutDigest
	oldF := filepath.Join(sess.dir, sess.old+".yml")
	newF := filepath.Join(sess.dir, sess.new+".yml")
	if _, err := os.Stat(oldF); err == nil {
		d.OldExists = true
		if b, err := os.ReadFile(oldF); err == nil {
			d.OldSHA256 = hex.EncodeToString(sha256SumBytes(b))
		}
	}
	if _, err := os.Stat(newF); err == nil {
		d.NewExists = true
		if b, err := os.ReadFile(newF); err == nil {
			d.NewSHA256 = hex.EncodeToString(sha256SumBytes(b))
		}
	}
	return d
}

func sha256SumBytes(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func persistStateFile(t *testing.T, env *testEnv) {
	t.Helper()
	env.srv.mu.Lock()
	err := env.srv.saveLocked()
	env.srv.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
}

func makeStateSaveFail(t *testing.T, stateFile string) {
	t.Helper()
	if err := os.Chmod(filepath.Dir(stateFile), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateFile, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Dir(stateFile), 0o755)
		_ = os.Chmod(stateFile, 0o644)
	})
}

func assertStateFileNodeKey(t *testing.T, stateFile, wantKey, absentKey string) {
	t.Helper()
	data, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Nodes map[string]json.RawMessage `json:"nodes"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if wantKey != "" && doc.Nodes[wantKey] == nil {
		t.Fatalf("state file missing node %q: %s", wantKey, data)
	}
	if absentKey != "" && doc.Nodes[absentKey] != nil {
		t.Fatalf("state file should not have %q: %s", absentKey, data)
	}
}

func activeNode(env *testEnv, name, peerID string) {
	env.srv.mu.Lock()
	defer env.srv.mu.Unlock()
	env.srv.state.Nodes[name] = &NodeRecord{
		PeerName: name, PeerID: peerID, Status: NodeActive,
		Groups: []string{"ops"},
		Certs:  []IssuedCert{{Serial: "9001", IssuedAt: time.Now(), NotAfter: time.Now().Add(24 * time.Hour)}},
	}
}

func TestRenamePeerSaveFailsAfterForwardMoveRollsBack(t *testing.T) {
	env := newTestEnv(t)
	cfgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfgDir, "src.yml"), []byte("node: src\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ren := &testConfigRenamer{dir: cfgDir}
	stateFile := env.srv.opts.StateFile
	ren.afterBegin = func() { makeStateSaveFail(t, stateFile) }
	env.srv.opts.NodeConfigRenamer = ren
	activeNode(env, "src", "12D3KooWFileRoll")
	persistStateFile(t, env)

	_, err := env.srv.RenamePeer("src", "dst")
	if err == nil {
		t.Fatal("expected save failure")
	}
	var pe *RenamePeerError
	if !errors.As(err, &pe) || !pe.Report.FileMoved || !pe.Report.ReverseMoved || !pe.Report.RollbackFinished {
		t.Fatalf("report = %+v err=%v", pe, err)
	}
	if !strings.Contains(err.Error(), "rollback_finished=true") {
		t.Fatalf("operator error missing rollback detail: %v", err)
	}
	env.srv.mu.Lock()
	defer env.srv.mu.Unlock()
	if env.srv.state.Nodes["src"] == nil || env.srv.state.Nodes["dst"] != nil {
		t.Fatal("state not rolled back to old key")
	}
	assertStateFileNodeKey(t, stateFile, "src", "dst")
	data, _ := os.ReadFile(filepath.Join(cfgDir, "src.yml"))
	if string(data) != "node: src\n" {
		t.Fatalf("src.yml = %q", data)
	}
}

func TestRenamePeerMissingSourceSaveFailsKeepsCreatedNewYAML(t *testing.T) {
	env := newTestEnv(t)
	cfgDir := t.TempDir()
	stateFile := env.srv.opts.StateFile
	ren := &testConfigRenamer{dir: cfgDir, afterBegin: func() {
		_ = os.WriteFile(filepath.Join(cfgDir, "dst.yml"), []byte("intruder\n"), 0o600)
		makeStateSaveFail(t, stateFile)
	}}
	env.srv.opts.NodeConfigRenamer = ren
	activeNode(env, "src", "12D3KooWNoSrc")
	persistStateFile(t, env)

	_, err := env.srv.RenamePeer("src", "dst")
	if err == nil {
		t.Fatal("expected save failure")
	}
	var pe *RenamePeerError
	if !errors.As(err, &pe) || pe.Report.FileMoved || pe.Report.ReverseMoved {
		t.Fatalf("unexpected rollback: %+v", pe)
	}
	if !strings.Contains(err.Error(), "file_moved=false") {
		t.Fatalf("operator error: %v", err)
	}
	assertStateFileNodeKey(t, stateFile, "src", "dst")
	data, _ := os.ReadFile(filepath.Join(cfgDir, "dst.yml"))
	if string(data) != "intruder\n" {
		t.Fatalf("dst.yml = %q", data)
	}
}

func TestRenamePeerCRLRegenFailsAfterForwardMove(t *testing.T) {
	env := newTestEnv(t)
	cfgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfgDir, "src.yml"), []byte("v: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env.srv.opts.NodeConfigRenamer = &testConfigRenamer{dir: cfgDir}
	activeNode(env, "src", "12D3KooWCRLFail")
	persistStateFile(t, env)
	stateFile := env.srv.opts.StateFile
	env.srv.mu.Lock()
	env.srv.issuerKey = nil
	env.srv.mu.Unlock()

	_, err := env.srv.RenamePeer("src", "dst")
	if err == nil {
		t.Fatal("expected CRL failure")
	}
	if !strings.Contains(err.Error(), "rename file rollback") {
		t.Fatalf("operator error: %v", err)
	}
	assertStateFileNodeKey(t, stateFile, "src", "dst")
	if data, _ := os.ReadFile(filepath.Join(cfgDir, "src.yml")); string(data) != "v: 1\n" {
		t.Fatalf("file rollback failed: %q", data)
	}
}

func TestRenamePeerSaveFailsExistingOldBlocksRollback(t *testing.T) {
	env := newTestEnv(t)
	cfgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfgDir, "src.yml"), []byte("orig\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateFile := env.srv.opts.StateFile
	ren := &testConfigRenamer{dir: cfgDir, afterBegin: func() {
		_ = os.WriteFile(filepath.Join(cfgDir, "src.yml"), []byte("blocker\n"), 0o600)
		makeStateSaveFail(t, stateFile)
	}}
	env.srv.opts.NodeConfigRenamer = ren
	activeNode(env, "src", "12D3KooWBlock")
	persistStateFile(t, env)

	_, err := env.srv.RenamePeer("src", "dst")
	if err == nil {
		t.Fatal("expected failure")
	}
	var pe *RenamePeerError
	if !errors.As(err, &pe) || !pe.Report.FileMoved || pe.Report.ReverseMoved || pe.Report.RollbackFinished {
		t.Fatalf("report = %+v", pe)
	}
	if !strings.Contains(err.Error(), "rollback_finished=false") {
		t.Fatalf("operator error: %v", err)
	}
	assertStateFileNodeKey(t, stateFile, "src", "dst")
	if data, _ := os.ReadFile(filepath.Join(cfgDir, "src.yml")); string(data) != "blocker\n" {
		t.Fatalf("external src.yml preserved: %q", data)
	}
	if data, _ := os.ReadFile(filepath.Join(cfgDir, "dst.yml")); string(data) != "orig\n" {
		t.Fatalf("dst.yml should keep moved bytes: %q", data)
	}
}

func TestRenamePeerReverseVerifyFailReportsOperatorError(t *testing.T) {
	env := newTestEnv(t)
	cfgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfgDir, "src.yml"), []byte("good\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateFile := env.srv.opts.StateFile
	ren := &testConfigRenamer{
		dir: cfgDir,
		afterBegin: func() {
			makeStateSaveFail(t, stateFile)
		},
		afterReverse: func(dir, old string) {
			_ = os.WriteFile(filepath.Join(dir, old+".yml"), []byte("bad\n"), 0o600)
		},
	}
	env.srv.opts.NodeConfigRenamer = ren
	activeNode(env, "src", "12D3KooWPostVer")
	persistStateFile(t, env)

	_, err := env.srv.RenamePeer("src", "dst")
	if err == nil {
		t.Fatal("expected failure")
	}
	var pe *RenamePeerError
	if !errors.As(err, &pe) || !pe.Report.FileMoved || !pe.Report.ReverseMoved || pe.Report.RollbackFinished {
		t.Fatalf("want reverse without finished rollback: %+v", pe)
	}
	if !strings.Contains(err.Error(), "rollback_finished=false") {
		t.Fatalf("operator error: %v", err)
	}
	assertStateFileNodeKey(t, stateFile, "src", "dst")
}