//go:build linux

package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"pnet/enroll"

	"golang.org/x/sys/unix"
)

type nodeConfigRenameSession struct {
	runtime *nodeRuntime
	root    *os.Root
	dir     *os.File
	old     string
	new     string
}

type nodeConfigRenamer struct {
	runtime *nodeRuntime
}

// afterReverseRenameTestHook runs after a successful reverse renameat2 in Rollback (tests).
var afterReverseRenameTestHook func()

// afterForwardRenameTestHook runs after a successful forward renameat2 in moveVerifiedRegularAt (tests).
var afterForwardRenameTestHook func()

// renameSyscallDoneError means renameat2 on the session dir fd succeeded but a later check or undo failed.
type renameSyscallDoneError struct {
	cause   error
	undoErr error
}

func (e *renameSyscallDoneError) Error() string {
	if e.undoErr != nil {
		return fmt.Sprintf("%v (undo rename: %v)", e.cause, e.undoErr)
	}
	return e.cause.Error()
}

func (e *renameSyscallDoneError) Unwrap() error { return e.cause }

func renameSyscallSucceeded(err error) bool {
	var done *renameSyscallDoneError
	return errors.As(err, &done)
}

func failAfterRenameSyscall(dir *os.File, newName, oldName string, cause error) error {
	undoErr := renameatNoReplace(dir, newName, oldName)
	return &renameSyscallDoneError{cause: cause, undoErr: undoErr}
}

func (r *nodeRuntime) nodeConfigRenamer() enroll.NodeConfigRenamer {
	return &nodeConfigRenamer{runtime: r}
}

func nodeYAMLName(peer string) (string, error) {
	peer = strings.TrimSpace(peer)
	if peer == "" || strings.Contains(peer, "/") || strings.Contains(peer, `\`) || strings.Contains(peer, "..") {
		return "", fmt.Errorf("invalid peername %q", peer)
	}
	return peer + ".yml", nil
}

func snapshotFromFile(f *os.File) (enroll.FileSnapshot, error) {
	if f == nil {
		return enroll.FileSnapshot{}, fmt.Errorf("missing file handle")
	}
	fd := int(f.Fd())
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return enroll.FileSnapshot{}, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return enroll.FileSnapshot{}, fmt.Errorf("%w: not a regular file", enroll.ErrInvalid)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return enroll.FileSnapshot{}, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return enroll.FileSnapshot{}, err
	}
	sum := sha256.Sum256(data)
	return enroll.FileSnapshot{
		SHA256: sum[:],
		Size:   st.Size,
		Inode:  st.Ino,
		Dev:    uint64(st.Dev),
		Mtime:  time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UnixNano(),
	}, nil
}

func openSnapshotRegularAt(dir *os.File, name string) (enroll.FileSnapshot, *os.File, error) {
	if dir == nil {
		return enroll.FileSnapshot{}, nil, fmt.Errorf("missing config directory handle")
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return enroll.FileSnapshot{}, nil, fmt.Errorf("%w: %s is a symlink", enroll.ErrInvalid, name)
		}
		return enroll.FileSnapshot{}, nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		_ = unix.Close(fd)
		return enroll.FileSnapshot{}, nil, fmt.Errorf("open %s", name)
	}
	snap, err := snapshotFromFile(f)
	if err != nil {
		f.Close()
		return enroll.FileSnapshot{}, nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return enroll.FileSnapshot{}, nil, err
	}
	return snap, f, nil
}

func snapshotRegularAt(dir *os.File, name string) (enroll.FileSnapshot, error) {
	snap, f, err := openSnapshotRegularAt(dir, name)
	if f != nil {
		f.Close()
	}
	return snap, err
}

func dentryStatAt(dirFD int, name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return st, err
	}
	return st, nil
}

func regularFileMatchesFD(st unix.Stat_t, stFd syscall.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG &&
		st.Ino == stFd.Ino && uint64(st.Dev) == uint64(stFd.Dev) && st.Size == stFd.Size
}

func moveVerifiedRegularAt(dir *os.File, verified *os.File, oldName, newName string) error {
	if dir == nil || verified == nil {
		return fmt.Errorf("missing directory or verified file handle")
	}
	dirFD := int(dir.Fd())
	fileFD := int(verified.Fd())
	var stFd syscall.Stat_t
	if err := syscall.Fstat(fileFD, &stFd); err != nil {
		return err
	}
	stOld, err := dentryStatAt(dirFD, oldName)
	if err != nil {
		return err
	}
	if !regularFileMatchesFD(stOld, stFd) {
		return fmt.Errorf("%w: %s changed before rename", enroll.ErrConflict, oldName)
	}
	if err := renameatNoReplace(dir, oldName, newName); err != nil {
		return err
	}
	if afterForwardRenameTestHook != nil {
		afterForwardRenameTestHook()
	}
	stNew, err := dentryStatAt(dirFD, newName)
	if err != nil {
		return failAfterRenameSyscall(dir, newName, oldName, err)
	}
	if stNew.Ino != stFd.Ino || uint64(stNew.Dev) != uint64(stFd.Dev) {
		return failAfterRenameSyscall(dir, newName, oldName,
			fmt.Errorf("%w: destination is not the verified file", enroll.ErrConflict))
	}
	if _, err := dentryStatAt(dirFD, oldName); err == nil {
		return failAfterRenameSyscall(dir, newName, oldName,
			fmt.Errorf("%w: source path still present after rename", enroll.ErrConflict))
	} else if !errors.Is(err, syscall.ENOENT) {
		return failAfterRenameSyscall(dir, newName, oldName, err)
	}
	return nil
}

func sha256AtDir(dir *os.File, name string) (string, error) {
	snap, err := snapshotRegularAt(dir, name)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(snap.SHA256), nil
}

func snapshotsEqual(a, b enroll.FileSnapshot) bool {
	return a.Size == b.Size && a.Inode == b.Inode && a.Dev == b.Dev &&
		a.Mtime == b.Mtime &&
		len(a.SHA256) == len(b.SHA256) && string(a.SHA256) == string(b.SHA256)
}

func renameatNoReplace(dir *os.File, oldName, newName string) error {
	if dir == nil {
		return fmt.Errorf("missing config directory handle")
	}
	return unix.Renameat2(int(dir.Fd()), oldName, int(dir.Fd()), newName, unix.RENAME_NOREPLACE)
}

func (n *nodeConfigRenamer) Begin(old, new string) (enroll.NodeConfigRenameHandle, bool, enroll.FileSnapshot, error) {
	dir := strings.TrimSpace(n.runtime.cfg.P2P.ConfigDir)
	if dir == "" {
		return nil, false, enroll.FileSnapshot{}, nil
	}
	n.runtime.configNodeYAMLMu.Lock()
	oldRel, err := nodeYAMLName(old)
	if err != nil {
		n.runtime.configNodeYAMLMu.Unlock()
		return nil, false, enroll.FileSnapshot{}, err
	}
	newRel, err := nodeYAMLName(new)
	if err != nil {
		n.runtime.configNodeYAMLMu.Unlock()
		return nil, false, enroll.FileSnapshot{}, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		n.runtime.configNodeYAMLMu.Unlock()
		return nil, false, enroll.FileSnapshot{}, fmt.Errorf("open config_dir: %w", err)
	}
	dirFile, err := root.Open(".")
	if err != nil {
		root.Close()
		n.runtime.configNodeYAMLMu.Unlock()
		return nil, false, enroll.FileSnapshot{}, err
	}
	sess := &nodeConfigRenameSession{runtime: n.runtime, root: root, dir: dirFile, old: oldRel, new: newRel}

	if _, err := root.Lstat(newRel); err == nil {
		sess.close()
		return nil, false, enroll.FileSnapshot{}, fmt.Errorf("%w: target config exists", enroll.ErrConflict)
	} else if !errors.Is(err, os.ErrNotExist) {
		sess.close()
		return nil, false, enroll.FileSnapshot{}, err
	}
	if _, err := root.Lstat(oldRel); errors.Is(err, os.ErrNotExist) {
		return sess, false, enroll.FileSnapshot{}, nil
	} else if err != nil {
		sess.close()
		return nil, false, enroll.FileSnapshot{}, err
	}
	snap, verified, err := openSnapshotRegularAt(dirFile, oldRel)
	if err != nil {
		sess.close()
		return nil, false, enroll.FileSnapshot{}, err
	}
	defer verified.Close()
	if err := moveVerifiedRegularAt(dirFile, verified, oldRel, newRel); err != nil {
		if renameSyscallSucceeded(err) {
			return sess, true, snap, err
		}
		sess.close()
		if errors.Is(err, unix.EEXIST) {
			return nil, false, enroll.FileSnapshot{}, fmt.Errorf("%w: target config exists", enroll.ErrConflict)
		}
		return nil, false, enroll.FileSnapshot{}, err
	}
	return sess, true, snap, nil
}

func (s *nodeConfigRenameSession) close() {
	if s.dir != nil {
		_ = s.dir.Close()
	}
	if s.root != nil {
		_ = s.root.Close()
	}
	if s.runtime != nil {
		s.runtime.configNodeYAMLMu.Unlock()
	}
}

func (n *nodeConfigRenamer) Rollback(handle enroll.NodeConfigRenameHandle, snap enroll.FileSnapshot) (bool, bool, error) {
	sess, ok := handle.(*nodeConfigRenameSession)
	if !ok || sess == nil {
		return false, false, fmt.Errorf("invalid rename session")
	}
	id, verified, err := openSnapshotRegularAt(sess.dir, sess.new)
	if err != nil {
		return false, false, nil
	}
	defer verified.Close()
	if !snapshotsEqual(id, snap) {
		return false, false, nil
	}
	if _, err := sess.root.Lstat(sess.old); err == nil {
		return false, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, false, err
	}
	if err := moveVerifiedRegularAt(sess.dir, verified, sess.new, sess.old); err != nil {
		if renameSyscallSucceeded(err) {
			return true, false, err
		}
		return false, false, err
	}
	if afterReverseRenameTestHook != nil {
		afterReverseRenameTestHook()
	}
	after, err := snapshotRegularAt(sess.dir, sess.old)
	if err != nil {
		return true, false, err
	}
	if !snapshotsEqual(after, snap) {
		return true, false, nil
	}
	return true, true, nil
}

func (n *nodeConfigRenamer) LayoutDigest(handle enroll.NodeConfigRenameHandle, _ enroll.FileSnapshot) enroll.RenameLayoutDigest {
	sess, ok := handle.(*nodeConfigRenameSession)
	if !ok || sess == nil || sess.dir == nil {
		return enroll.RenameLayoutDigest{}
	}
	var out enroll.RenameLayoutDigest
	if _, err := sess.root.Lstat(sess.old); err == nil {
		out.OldExists = true
		if h, err := sha256AtDir(sess.dir, sess.old); err == nil {
			out.OldSHA256 = h
		}
	}
	if _, err := sess.root.Lstat(sess.new); err == nil {
		out.NewExists = true
		if h, err := sha256AtDir(sess.dir, sess.new); err == nil {
			out.NewSHA256 = h
		}
	}
	return out
}

func (n *nodeConfigRenamer) Commit(handle enroll.NodeConfigRenameHandle) {}

func (n *nodeConfigRenamer) Close(handle enroll.NodeConfigRenameHandle) {
	sess, _ := handle.(*nodeConfigRenameSession)
	if sess != nil {
		sess.close()
	}
}

func (r *nodeRuntime) withNodeYAMLLease(fn func() error) error {
	r.configNodeYAMLMu.Lock()
	defer r.configNodeYAMLMu.Unlock()
	return fn()
}
