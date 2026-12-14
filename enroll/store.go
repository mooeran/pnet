package enroll

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const stateVersion = 1

type NodeStatus string

const (
	NodeActive  NodeStatus = "active"
	NodeRevoked NodeStatus = "revoked"
)

// IssuedCert tracks every unexpired certificate so revocation can list all of
// them, including ones superseded by renewal.
type IssuedCert struct {
	Serial   string    `json:"serial"`
	IssuedAt time.Time `json:"issued_at"`
	NotAfter time.Time `json:"not_after"`
}

type NodeRecord struct {
	PeerName                string       `json:"peername"`
	PeerID                  string       `json:"peerid"`
	Groups                  []string     `json:"groups,omitempty"`
	Hostname                string       `json:"hostname,omitempty"`
	OS                      string       `json:"os,omitempty"`
	Status                  NodeStatus   `json:"status"`
	Certs                   []IssuedCert `json:"certs,omitempty"`
	SupersededCerts         []IssuedCert `json:"superseded_certs,omitempty"`
	RenameSupersededSerials []string     `json:"rename_superseded_serials,omitempty"`
	CreatedAt               time.Time    `json:"created_at"`
	UpdatedAt               time.Time    `json:"updated_at"`
	RevokedAt               *time.Time   `json:"revoked_at,omitempty"`
}

// NotAfter returns the expiry of the newest certificate.
func (n NodeRecord) NotAfter() time.Time {
	var latest time.Time
	for _, c := range n.Certs {
		if c.NotAfter.After(latest) {
			latest = c.NotAfter
		}
	}
	return latest
}

type PendingRequest struct {
	ID            string    `json:"id"`
	Code          string    `json:"code"`
	PeerName      string    `json:"peername"`
	PeerID        string    `json:"peerid"`
	Hostname      string    `json:"hostname,omitempty"`
	OS            string    `json:"os,omitempty"`
	RemoteAddr    string    `json:"remote_addr,omitempty"`
	CSRPEM        string    `json:"csr"`
	PollTokenHash string    `json:"poll_token_hash"`
	Nonce         int64     `json:"nonce"`
	Status        Status    `json:"status"`
	Message       string    `json:"message,omitempty"`
	Bundle        *Bundle   `json:"bundle,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type AuthKey struct {
	ID          string    `json:"id"`
	Hash        string    `json:"hash"`
	Groups      []string  `json:"groups,omitempty"`
	Reusable    bool      `json:"reusable"`
	Uses        int       `json:"uses"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func (k AuthKey) Usable(now time.Time) bool {
	return now.Before(k.ExpiresAt) && (k.Reusable || k.Uses == 0)
}

type RevokedEntry struct {
	Serial    string    `json:"serial"`
	PeerName  string    `json:"peername,omitempty"`
	RevokedAt time.Time `json:"revoked_at"`
	// NotAfter lets expired entries be pruned from the CRL.
	NotAfter time.Time `json:"not_after"`
	// Reason optionally distinguishes group-change revocations from full node revocation.
	Reason string `json:"reason,omitempty"`
	// Independent marks a serial revoked outside supersede audit (e.g. gossiped CRL).
	Independent bool `json:"independent,omitempty"`
}

type State struct {
	Version   int                        `json:"version"`
	Nodes     map[string]*NodeRecord     `json:"nodes"`
	Pending   map[string]*PendingRequest `json:"pending"`
	AuthKeys  map[string]*AuthKey        `json:"authkeys"`
	Revoked   []RevokedEntry             `json:"revoked,omitempty"`
	CRLNumber int64                      `json:"crl_number,omitempty"`
}

func newState() *State {
	return &State{
		Version:  stateVersion,
		Nodes:    make(map[string]*NodeRecord),
		Pending:  make(map[string]*PendingRequest),
		AuthKeys: make(map[string]*AuthKey),
	}
}

func cloneNodeRecord(n *NodeRecord) NodeRecord {
	copyRec := *n
	copyRec.Groups = append([]string(nil), n.Groups...)
	copyRec.Certs = append([]IssuedCert(nil), n.Certs...)
	copyRec.SupersededCerts = append([]IssuedCert(nil), n.SupersededCerts...)
	copyRec.RenameSupersededSerials = append([]string(nil), n.RenameSupersededSerials...)
	if n.RevokedAt != nil {
		ts := *n.RevokedAt
		copyRec.RevokedAt = &ts
	}
	return copyRec
}

// clone isolates mutations until their state file has been committed. Bundles
// are immutable after issuance, so pending requests can share their bundle.
func (s *State) clone() *State {
	out := newState()
	out.Version = s.Version
	out.CRLNumber = s.CRLNumber
	out.Revoked = append([]RevokedEntry(nil), s.Revoked...)
	for id, n := range s.Nodes {
		copyRec := cloneNodeRecord(n)
		out.Nodes[id] = &copyRec
	}
	for id, p := range s.Pending {
		copy := *p
		out.Pending[id] = &copy
	}
	for id, k := range s.AuthKeys {
		copy := *k
		copy.Groups = append([]string(nil), k.Groups...)
		out.AuthKeys[id] = &copy
	}
	return out
}

func loadState(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return newState(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read enroll state %s: %w", path, err)
	}
	st := newState()
	if err := json.Unmarshal(data, st); err != nil {
		return nil, fmt.Errorf("parse enroll state %s: %w", path, err)
	}
	if st.Version != stateVersion {
		return nil, fmt.Errorf("enroll state %s has version %d, want %d", path, st.Version, stateVersion)
	}
	if st.Nodes == nil {
		st.Nodes = make(map[string]*NodeRecord)
	}
	if st.Pending == nil {
		st.Pending = make(map[string]*PendingRequest)
	}
	if st.AuthKeys == nil {
		st.AuthKeys = make(map[string]*AuthKey)
	}
	return st, nil
}

// saveState writes atomically with 0600 permissions.
func saveState(path string, st *State) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode enroll state: %w", err)
	}
	return WriteFileAtomic(path, data, 0o600)
}

// WriteFileAtomic writes data to a temp file in the same directory and renames
// it over path.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after successful rename
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}
