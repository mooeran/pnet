package enroll

// FileSnapshot captures config_dir node YAML identity before a forward rename.
type FileSnapshot struct {
	SHA256 []byte
	Size   int64
	Inode  uint64
	Dev    uint64
	// Mtime is modification time in Unix nanoseconds (Linux).
	Mtime int64
}

// NodeConfigRenameHandle is held open from Begin until Close.
type NodeConfigRenameHandle any

// NodeConfigRenamer manages protected renames of config_dir/<peername>.yml.
type NodeConfigRenamer interface {
	Begin(old, new string) (handle NodeConfigRenameHandle, moved bool, snap FileSnapshot, err error)
	Rollback(handle NodeConfigRenameHandle, snap FileSnapshot) (reverseMoved, rollbackFinished bool, err error)
	Commit(handle NodeConfigRenameHandle)
	Close(handle NodeConfigRenameHandle)
	// LayoutDigest inspects <old>.yml and <new>.yml under the open rename session.
	LayoutDigest(handle NodeConfigRenameHandle, snap FileSnapshot) RenameLayoutDigest
}
