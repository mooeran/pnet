package webui

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	metaStateVersion    = 1
	maxDisplayNameRunes = 64
	maxMetaEntries      = 4096
	maxMetaFileBytes    = 1 << 20
)

type metaFilePayload struct {
	Version      int               `json:"version"`
	DisplayNames map[string]string `json:"display_names,omitempty"`
}

// NodeMetaStore persists Web UI-specific per-node metadata (display names)
// atomically in a symlink-safe JSON file.
type NodeMetaStore struct {
	path         string
	mu           sync.RWMutex
	displayNames map[string]string
}

// NormalizeDisplayName trims surrounding whitespace and validates a friendly
// node display name. Empty input clears the display name.
func NormalizeDisplayName(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: display name must not contain control characters", ErrInvalidName)
		}
	}
	if utf8.RuneCountInString(s) > maxDisplayNameRunes {
		return "", fmt.Errorf("%w: display name exceeds %d characters", ErrInvalidName, maxDisplayNameRunes)
	}
	return s, nil
}

// ValidatePeerPathName validates a peername segment for node-scoped APIs.
func ValidatePeerPathName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || name == "." || len(name) > 128 || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return "", fmt.Errorf("%w: invalid peername", ErrInvalidName)
	}
	for _, r := range name {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("%w: invalid peername", ErrInvalidName)
		}
	}
	return name, nil
}

func openMetaDirRoot(dirAbs string, createIfMissing bool) (*os.Root, error) {
	info, err := os.Lstat(dirAbs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && createIfMissing {
			if mkErr := os.MkdirAll(dirAbs, 0o700); mkErr != nil {
				return nil, mkErr
			}
			info, err = os.Lstat(dirAbs)
		}
		if err != nil {
			return nil, err
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ErrSymlink, dirAbs)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory", ErrInvalidName, dirAbs)
	}
	return os.OpenRoot(dirAbs)
}

// NewNodeMetaStore loads (when path exists) or initializes an in-memory/file
// store for node display names. An empty path runs purely in memory.
func NewNodeMetaStore(path string) (*NodeMetaStore, error) {
	ms := &NodeMetaStore{
		path:         strings.TrimSpace(path),
		displayNames: make(map[string]string),
	}
	if ms.path == "" {
		return ms, nil
	}
	abs, err := filepath.Abs(ms.path)
	if err != nil {
		return nil, err
	}
	ms.path = abs

	dir := filepath.Dir(ms.path)
	base := filepath.Base(ms.path)
	root, err := openMetaDirRoot(dir, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ms, nil
		}
		return nil, err
	}
	defer root.Close()

	// Open inside os.Root first to avoid Lstat->Open TOCTOU and natively refuse symlinks.
	f, err := root.Open(base)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ms, nil
		}
		if info, lErr := root.Lstat(base); lErr == nil && info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: webui metadata %s", ErrSymlink, ms.path)
		}
		return nil, fmt.Errorf("open webui metadata %s: %w", ms.path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat webui metadata %s: %w", ms.path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: webui metadata %s is not a regular file", ErrInvalidName, ms.path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxMetaFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read webui metadata %s: %w", ms.path, err)
	}
	if int64(len(data)) > maxMetaFileBytes {
		return nil, fmt.Errorf("webui metadata %s exceeds %d bytes", ms.path, maxMetaFileBytes)
	}
	var payload metaFilePayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("parse webui metadata %s: %w", ms.path, err)
	}
	if payload.Version != 0 && payload.Version != metaStateVersion {
		return nil, fmt.Errorf("webui metadata %s has version %d, want %d", ms.path, payload.Version, metaStateVersion)
	}
	for k, v := range payload.DisplayNames {
		peerName, err := ValidatePeerPathName(k)
		if err != nil {
			continue
		}
		cleanName, err := NormalizeDisplayName(v)
		if err != nil || cleanName == "" {
			continue
		}
		ms.displayNames[peerName] = cleanName
		if len(ms.displayNames) >= maxMetaEntries {
			break
		}
	}
	return ms, nil
}

// GetDisplayName returns the stored display name for peerName, or "".
func (ms *NodeMetaStore) GetDisplayName(peerName string) string {
	if ms == nil {
		return ""
	}
	ms.mu.RLock()
	defer ms.mu.RUnlock()
	return ms.displayNames[peerName]
}

// Snapshot returns a copy of all stored display names.
func (ms *NodeMetaStore) Snapshot() map[string]string {
	if ms == nil {
		return nil
	}
	ms.mu.RLock()
	defer ms.mu.RUnlock()
	out := make(map[string]string, len(ms.displayNames))
	for k, v := range ms.displayNames {
		out[k] = v
	}
	return out
}

// SetDisplayName stores or clears (when displayName trims to "") the friendly
// display name for peerName, persisting atomically when configured with a path.
func (ms *NodeMetaStore) SetDisplayName(peerName, displayName string) (string, error) {
	if ms == nil {
		return "", fmt.Errorf("%w: metadata store not initialized", ErrDisabled)
	}
	cleanPeer, err := ValidatePeerPathName(peerName)
	if err != nil {
		return "", err
	}
	cleanName, err := NormalizeDisplayName(displayName)
	if err != nil {
		return "", err
	}

	ms.mu.Lock()
	defer ms.mu.Unlock()

	prevVal, hadPrev := ms.displayNames[cleanPeer]
	if cleanName == "" {
		if !hadPrev {
			return "", nil
		}
		delete(ms.displayNames, cleanPeer)
	} else {
		if !hadPrev && len(ms.displayNames) >= maxMetaEntries {
			return "", fmt.Errorf("%w: display name table full", ErrConflict)
		}
		if hadPrev && prevVal == cleanName {
			return cleanName, nil
		}
		ms.displayNames[cleanPeer] = cleanName
	}

	if err := ms.saveLocked(); err != nil {
		if hadPrev {
			ms.displayNames[cleanPeer] = prevVal
		} else {
			delete(ms.displayNames, cleanPeer)
		}
		return "", err
	}
	return cleanName, nil
}

func (ms *NodeMetaStore) saveLocked() error {
	if ms.path == "" {
		return nil
	}
	dir := filepath.Dir(ms.path)
	base := filepath.Base(ms.path)
	root, err := openMetaDirRoot(dir, true)
	if err != nil {
		return err
	}
	defer root.Close()

	if info, err := root.Lstat(base); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: webui metadata %s", ErrSymlink, ms.path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: webui metadata %s is not a regular file", ErrInvalidName, ms.path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	payload := metaFilePayload{
		Version:      metaStateVersion,
		DisplayNames: ms.displayNames,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("encode webui metadata: %w", err)
	}
	return writeFileAtomicInRoot(root, base, data, 0o600)
}

func writeFileAtomicInRoot(root *os.Root, name string, data []byte, mode os.FileMode) error {
	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return err
	}
	tmpName := fmt.Sprintf(".%s.%s.tmp", name, hex.EncodeToString(randBuf[:]))
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("create temp file %s: %w", tmpName, err)
	}
	defer root.Remove(tmpName)

	if err := f.Chmod(mode); err != nil {
		f.Close()
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", tmpName, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync %s: %w", tmpName, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpName, err)
	}
	if err := root.Rename(tmpName, name); err != nil {
		return fmt.Errorf("replace %s: %w", name, err)
	}
	return nil
}
