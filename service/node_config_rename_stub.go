//go:build !linux

package service

import (
	"fmt"
	"strings"

	"pnet/enroll"
)

type nodeConfigRenamer struct {
	runtime *nodeRuntime
}

func (r *nodeRuntime) nodeConfigRenamer() enroll.NodeConfigRenamer {
	return &nodeConfigRenamer{runtime: r}
}

func (n *nodeConfigRenamer) Begin(old, new string) (enroll.NodeConfigRenameHandle, bool, enroll.FileSnapshot, error) {
	dir := strings.TrimSpace(n.runtime.cfg.P2P.ConfigDir)
	if dir == "" {
		return nil, false, enroll.FileSnapshot{}, nil
	}
	return nil, false, enroll.FileSnapshot{}, fmt.Errorf("atomic no-overwrite config rename is not supported on this platform")
}

func (n *nodeConfigRenamer) Rollback(handle enroll.NodeConfigRenameHandle, snap enroll.FileSnapshot) (bool, bool, error) {
	return false, false, nil
}

func (n *nodeConfigRenamer) Commit(handle enroll.NodeConfigRenameHandle) {}

func (n *nodeConfigRenamer) Close(handle enroll.NodeConfigRenameHandle) {}

func (n *nodeConfigRenamer) LayoutDigest(handle enroll.NodeConfigRenameHandle, snap enroll.FileSnapshot) enroll.RenameLayoutDigest {
	return enroll.RenameLayoutDigest{}
}

func (r *nodeRuntime) withNodeYAMLLease(fn func() error) error {
	r.configNodeYAMLMu.Lock()
	defer r.configNodeYAMLMu.Unlock()
	return fn()
}
