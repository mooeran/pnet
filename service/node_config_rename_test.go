//go:build linux

package service

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"pnet/config"
	"pnet/enroll"
)

func TestNodeConfigRenameSessionForwardAndRollback(t *testing.T) {
	dir := t.TempDir()
	oldName, newName := "alpha", "beta"
	if err := os.WriteFile(filepath.Join(dir, oldName+".yml"), []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &nodeRuntime{cfg: &config.Config{P2P: config.P2PConfig{ConfigDir: dir}}}
	ren := r.nodeConfigRenamer().(*nodeConfigRenamer)
	sess, moved, snap, err := ren.Begin(oldName, newName)
	if err != nil || !moved {
		t.Fatalf("Begin: moved=%v err=%v", moved, err)
	}
	if _, err := os.Stat(filepath.Join(dir, newName + ".yml")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, oldName + ".yml")); !os.IsNotExist(err) {
		t.Fatal("old should be gone")
	}
	rev, finished, err := ren.Rollback(sess, snap)
	if err != nil || !rev || !finished {
		t.Fatalf("Rollback: rev=%v finished=%v err=%v", rev, finished, err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, oldName + ".yml"))
	if string(data) != "version: 1\n" {
		t.Fatalf("rollback content = %q", data)
	}
	ren.Close(sess)
}

func TestWriterHoldsLeaseBeforeRenameBegin(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hold.yml"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &nodeRuntime{cfg: &config.Config{P2P: config.P2PConfig{ConfigDir: dir}}}
	ren := r.nodeConfigRenamer().(*nodeConfigRenamer)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = r.withNodeYAMLLease(func() error {
			time.Sleep(200 * time.Millisecond)
			return enroll.WriteFileAtomic(filepath.Join(dir, "hold.yml"), []byte("yy"), 0o600)
		})
	}()
	time.Sleep(30 * time.Millisecond)
	begin := time.Now()
	sess, moved, _, err := ren.Begin("hold", "other")
	if err != nil {
		t.Fatalf("Begin err=%v", err)
	}
	if !moved {
		t.Fatal("expected forward rename")
	}
	if time.Since(begin) < 150*time.Millisecond {
		t.Fatal("rename should block on writer lease")
	}
	ren.Close(sess)
	wg.Wait()
}

func TestRenameRollbackRejectsSymlinkReplacement(t *testing.T) {
	dir := t.TempDir()
	content := []byte("original\n")
	if err := os.WriteFile(filepath.Join(dir, "src.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "elsewhere.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	r := &nodeRuntime{cfg: &config.Config{P2P: config.P2PConfig{ConfigDir: dir}}}
	ren := r.nodeConfigRenamer().(*nodeConfigRenamer)
	sess, moved, snap, err := ren.Begin("src", "dst")
	if err != nil || !moved {
		t.Fatalf("Begin: %v moved=%v", err, moved)
	}
	if err := os.Remove(filepath.Join(dir, "dst.yml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "elsewhere.yml"), filepath.Join(dir, "dst.yml")); err != nil {
		t.Fatal(err)
	}
	rev, fin, _ := ren.Rollback(sess, snap)
	if rev || fin {
		t.Fatalf("rollback should refuse symlink replacement: rev=%v fin=%v", rev, fin)
	}
	ren.Close(sess)
}

func TestRenameRollbackRefusesExistingOldPath(t *testing.T) {
	dir := t.TempDir()
	content := []byte("v: 1\n")
	if err := os.WriteFile(filepath.Join(dir, "src.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	r := &nodeRuntime{cfg: &config.Config{P2P: config.P2PConfig{ConfigDir: dir}}}
	ren := r.nodeConfigRenamer().(*nodeConfigRenamer)
	sess, moved, snap, err := ren.Begin("src", "dst")
	if err != nil || !moved {
		t.Fatalf("Begin: %v moved=%v", err, moved)
	}
	if err := os.WriteFile(filepath.Join(dir, "src.yml"), []byte("blocker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rev, fin, _ := ren.Rollback(sess, snap)
	if rev || fin {
		t.Fatalf("rollback should refuse existing old.yml: rev=%v fin=%v", rev, fin)
	}
	ren.Close(sess)
}

func TestForwardRenameSyscallDoneStillReportsMoved(t *testing.T) {
	dir := t.TempDir()
	content := []byte("keep-me\n")
	if err := os.WriteFile(filepath.Join(dir, "src.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	r := &nodeRuntime{cfg: &config.Config{P2P: config.P2PConfig{ConfigDir: dir}}}
	ren := r.nodeConfigRenamer().(*nodeConfigRenamer)
	prev := afterForwardRenameTestHook
	afterForwardRenameTestHook = func() {
		_ = os.WriteFile(filepath.Join(dir, "src.yml"), []byte("blocker\n"), 0o600)
	}
	t.Cleanup(func() { afterForwardRenameTestHook = prev })
	sess, moved, _, err := ren.Begin("src", "dst")
	if !moved {
		t.Fatalf("want moved=true after successful forward renameat2, got moved=%v err=%v", moved, err)
	}
	if err == nil || !renameSyscallSucceeded(err) {
		t.Fatalf("want syscall-done error, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "dst.yml")); err != nil {
		t.Fatalf("forward renameat2 should have left dst.yml in place: %v", err)
	}
	ren.Close(sess)
}

func TestReverseRenameSyscallDonePostCheckReportsReverseMoved(t *testing.T) {
	dir := t.TempDir()
	content := []byte("keep-me\n")
	if err := os.WriteFile(filepath.Join(dir, "src.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	r := &nodeRuntime{cfg: &config.Config{P2P: config.P2PConfig{ConfigDir: dir}}}
	ren := r.nodeConfigRenamer().(*nodeConfigRenamer)
	sess, moved, snap, err := ren.Begin("src", "dst")
	if err != nil || !moved {
		t.Fatalf("Begin: %v moved=%v", err, moved)
	}
	prevFwd := afterForwardRenameTestHook
	prevRev := afterReverseRenameTestHook
	afterForwardRenameTestHook = func() {
		_ = os.WriteFile(filepath.Join(dir, "dst.yml"), []byte("still-here\n"), 0o600)
	}
	afterReverseRenameTestHook = nil
	t.Cleanup(func() {
		afterForwardRenameTestHook = prevFwd
		afterReverseRenameTestHook = prevRev
	})
	rev, fin, rbErr := ren.Rollback(sess, snap)
	if !rev || fin {
		t.Fatalf("want reverseMoved=true rollback_finished=false: rev=%v fin=%v err=%v", rev, fin, rbErr)
	}
	if rbErr == nil || !renameSyscallSucceeded(rbErr) {
		t.Fatalf("want syscall-done error from reverse move, got %v", rbErr)
	}
	ren.Close(sess)
}

func TestRenameReverseMoveFailsPostVerification(t *testing.T) {
	dir := t.TempDir()
	content := []byte("keep-me\n")
	if err := os.WriteFile(filepath.Join(dir, "src.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	r := &nodeRuntime{cfg: &config.Config{P2P: config.P2PConfig{ConfigDir: dir}}}
	ren := r.nodeConfigRenamer().(*nodeConfigRenamer)
	sess, moved, snap, err := ren.Begin("src", "dst")
	if err != nil || !moved {
		t.Fatalf("Begin: %v moved=%v", err, moved)
	}
	prev := afterReverseRenameTestHook
	afterReverseRenameTestHook = func() {
		_ = os.WriteFile(filepath.Join(dir, "src.yml"), []byte("corrupt\n"), 0o600)
	}
	t.Cleanup(func() { afterReverseRenameTestHook = prev })
	rev, fin, _ := ren.Rollback(sess, snap)
	if !rev || fin {
		t.Fatalf("want reverse without finished verification: rev=%v fin=%v", rev, fin)
	}
	ren.Close(sess)
}

func TestMoveVerifiedInodeAfterSymlinkSwap(t *testing.T) {
	dir := t.TempDir()
	content := []byte("trusted-content\n")
	if err := os.WriteFile(filepath.Join(dir, "elsewhere.yml"), []byte("attacker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	df, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer df.Close()
	_, vf, err := openSnapshotRegularAt(df, "src.yml")
	if err != nil {
		t.Fatal(err)
	}
	defer vf.Close()
	if err := os.Remove(filepath.Join(dir, "src.yml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "elsewhere.yml"), filepath.Join(dir, "src.yml")); err != nil {
		t.Fatal(err)
	}
	if err := moveVerifiedRegularAt(df, vf, "src.yml", "dst.yml"); err == nil {
		t.Fatal("expected rename to fail when source was replaced by a symlink")
	}
	if _, err := os.Stat(filepath.Join(dir, "dst.yml")); !os.IsNotExist(err) {
		t.Fatalf("dst.yml must not be created: err=%v", err)
	}
}

func TestForwardRenamePreservesVerifiedInode(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "alpha.yml"), []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &nodeRuntime{cfg: &config.Config{P2P: config.P2PConfig{ConfigDir: dir}}}
	ren := r.nodeConfigRenamer().(*nodeConfigRenamer)
	sess, moved, snap, err := ren.Begin("alpha", "beta")
	if err != nil || !moved {
		t.Fatalf("Begin: moved=%v err=%v", moved, err)
	}
	st, err := os.Stat(filepath.Join(dir, "beta.yml"))
	if err != nil {
		t.Fatal(err)
	}
	stSys := st.Sys().(*syscall.Stat_t)
	if stSys.Ino != snap.Inode || uint64(stSys.Dev) != snap.Dev {
		t.Fatalf("dst inode/dev = %d/%d want %d/%d", stSys.Ino, stSys.Dev, snap.Inode, snap.Dev)
	}
	ren.Close(sess)
}

func TestSnapshotOpenRejectsSymlinkEntry(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "real.yml"), []byte("data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "real.yml"), filepath.Join(dir, "link.yml")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	df, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer df.Close()
	if _, err := snapshotRegularAt(df, "link.yml"); err == nil {
		t.Fatal("symlink must not be snapshotted")
	}
}