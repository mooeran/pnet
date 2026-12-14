package enroll

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// RenameLayoutDigest describes node YAML paths under config_dir during rollback.
type RenameLayoutDigest struct {
	OldExists bool
	NewExists bool
	OldSHA256 string
	NewSHA256 string
}

// RenameRollbackReport accompanies RenamePeer failures after a config file move.
type RenameRollbackReport struct {
	FileMoved        bool
	ReverseMoved     bool
	RollbackFinished bool
	SnapshotSHA256   string
	OldYAMLExists    bool
	NewYAMLExists    bool
	OldYAMLSHA256    string
	NewYAMLSHA256    string
}

func snapshotHex(snap FileSnapshot) string {
	if len(snap.SHA256) == 0 {
		return ""
	}
	return hex.EncodeToString(snap.SHA256)
}

// RenamePeerError reports state/file outcomes when RenamePeer does not commit.
type RenamePeerError struct {
	Cause  error
	Report RenameRollbackReport
}

func (e *RenamePeerError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%v", e.Cause)
	r := e.Report
	if r.FileMoved || r.ReverseMoved || r.RollbackFinished || r.SnapshotSHA256 != "" ||
		r.OldYAMLExists || r.NewYAMLExists || r.OldYAMLSHA256 != "" || r.NewYAMLSHA256 != "" {
		b.WriteString("; rename file rollback:")
		fmt.Fprintf(&b, " file_moved=%t reverse_moved=%t rollback_finished=%t",
			r.FileMoved, r.ReverseMoved, r.RollbackFinished)
		if r.SnapshotSHA256 != "" {
			fmt.Fprintf(&b, " snapshot_sha256=%s", r.SnapshotSHA256)
		}
		fmt.Fprintf(&b, " old_yml_exists=%t new_yml_exists=%t", r.OldYAMLExists, r.NewYAMLExists)
		if r.OldYAMLSHA256 != "" {
			fmt.Fprintf(&b, " old_yml_sha256=%s", r.OldYAMLSHA256)
		}
		if r.NewYAMLSHA256 != "" {
			fmt.Fprintf(&b, " new_yml_sha256=%s", r.NewYAMLSHA256)
		}
	}
	return b.String()
}

func (e *RenamePeerError) Unwrap() error { return e.Cause }
