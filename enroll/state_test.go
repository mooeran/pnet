package enroll

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"pnet/pki"
)

func submitLocal(t *testing.T, s *Server, name, authKey string) *EnrollResponse {
	t.Helper()
	keyFile := filepath.Join(t.TempDir(), "node.key")
	if _, err := pki.GenerateNodeKey(keyFile); err != nil {
		t.Fatal(err)
	}
	req := enrollRequestFor(t, keyFile, name)
	req.AuthKey = authKey
	req.Nonce = 1
	csr, peerName, peerID, err := s.parseEnrollCSR(req.CSRPEM)
	if err != nil {
		t.Fatal(err)
	}
	resp, _, _, err := s.enroll(req, csr, peerName, peerID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestExpiredRequestCannotBeApprovedOrPolled(t *testing.T) {
	for _, op := range []string{"approve", "reject", "poll"} {
		t.Run(op, func(t *testing.T) {
			s := newTestEnvWithListener(t, false).srv
			resp := submitLocal(t, s, "node1", "")
			s.state.Pending[resp.ID].ExpiresAt = time.Now().Add(-time.Second)
			switch op {
			case "approve":
				if _, err := s.Approve(resp.ID, nil, false); !errors.Is(err, ErrNotFound) {
					t.Fatalf("err=%v", err)
				}
			case "reject":
				if err := s.Reject(resp.ID, "expired"); !errors.Is(err, ErrNotFound) {
					t.Fatalf("err=%v", err)
				}
			case "poll":
				req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, PathEnrollStatus+resp.ID, nil)
				req.Header.Set("Authorization", "Bearer "+resp.PollToken)
				w := httptest.NewRecorder()
				s.handleStatus(w, req)
				if w.Code != http.StatusNotFound {
					t.Fatalf("status=%d", w.Code)
				}
			}
			if len(s.Nodes()) != 0 {
				t.Fatal("expired request issued a certificate")
			}
		})
	}
}

func TestForceApproveFailurePreservesOldNode(t *testing.T) {
	for _, failure := range []string{"config", "save"} {
		t.Run(failure, func(t *testing.T) {
			s := newTestEnvWithListener(t, false).srv
			first := submitLocal(t, s, "node1", "")
			if _, err := s.Approve(first.ID, nil, false); err != nil {
				t.Fatal(err)
			}
			replacement := submitLocal(t, s, "node1", "")
			before := s.state.clone()
			configFn, stateFile := s.opts.ClientConfig, s.opts.StateFile
			if failure == "config" {
				s.opts.ClientConfig = func(string, []string) ([]byte, error) { return nil, errors.New("config failed") }
			} else {
				s.opts.StateFile = t.TempDir() // rename over a directory fails even as root
			}
			if _, err := s.Approve(replacement.Code, nil, true); err == nil {
				t.Fatal("expected failure")
			}
			if !reflect.DeepEqual(before, s.state) || len(s.currentCRL) != 0 {
				t.Fatal("failed approval mutated state")
			}
			s.opts.ClientConfig, s.opts.StateFile = configFn, stateFile
			if _, err := s.Approve(replacement.Code, nil, true); err != nil {
				t.Fatal(err)
			}
			if s.state.Nodes["node1"].PeerID == before.Nodes["node1"].PeerID {
				t.Fatal("retry did not replace old node")
			}
		})
	}
}

func TestAdminSaveFailureRollsBack(t *testing.T) {
	for _, op := range []string{"revoke", "set-groups", "reject", "delete-key"} {
		t.Run(op, func(t *testing.T) {
			env := newTestEnvWithListener(t, false)
			s := env.srv
			resp := submitLocal(t, s, "node1", "")
			if op == "revoke" || op == "set-groups" {
				if _, err := s.Approve(resp.ID, nil, false); err != nil {
					t.Fatal(err)
				}
			}
			_, key, err := s.CreateAuthKey(nil, false, time.Hour, "test")
			if err != nil {
				t.Fatal(err)
			}
			before := s.state.clone()
			s.opts.StateFile = t.TempDir()
			switch op {
			case "revoke":
				_, err = s.Revoke("node1")
			case "set-groups":
				_, err = s.UpdateGroups("node1", []string{"ci"})
			case "reject":
				err = s.Reject(resp.ID, "test")
			case "delete-key":
				err = s.DeleteAuthKey(key.ID)
			}
			if err == nil {
				t.Fatal("expected save failure")
			}
			env.mu.Lock()
			published := len(env.crls)
			env.mu.Unlock()
			if !reflect.DeepEqual(before, s.state) || len(s.currentCRL) != 0 || published != 0 {
				t.Fatalf("failed operation mutated state or published CRL (published=%d)", published)
			}
		})
	}
}

func TestAuthKeySaveFailureDoesNotEnrollNode(t *testing.T) {
	s := newTestEnvWithListener(t, false).srv
	plain, key, err := s.CreateAuthKey(nil, false, time.Hour, "test")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "node.key")
	if _, err := pki.GenerateNodeKey(keyFile); err != nil {
		t.Fatal(err)
	}
	req := enrollRequestFor(t, keyFile, "node1")
	req.AuthKey = plain
	req.Nonce = 1
	csr, name, peerID, err := s.parseEnrollCSR(req.CSRPEM)
	if err != nil {
		t.Fatal(err)
	}
	stateFile := s.opts.StateFile
	before, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	s.opts.StateFile = t.TempDir()
	if _, _, _, err := s.enroll(req, csr, name, peerID, "127.0.0.1"); err == nil {
		t.Fatal("expected save failure")
	}
	if len(s.Nodes()) != 0 || s.state.AuthKeys[key.ID].Uses != 0 {
		t.Fatal("failed enrollment changed authorization")
	}
	s.opts.StateFile = stateFile
	after, err := os.ReadFile(stateFile)
	if err != nil || string(after) != string(before) {
		t.Fatal("durable state changed")
	}
	if _, _, _, err := s.enroll(req, csr, name, peerID, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
}

func TestExternalPeerNameConflict(t *testing.T) {
	s := newTestEnvWithListener(t, false).srv
	s.opts.PeerNameInUse = func(name, _ string) bool { return name == "db" }
	plain, _, err := s.CreateAuthKey(nil, true, time.Hour, "test")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "node.key")
	if _, err := pki.GenerateNodeKey(keyFile); err != nil {
		t.Fatal(err)
	}
	req := enrollRequestFor(t, keyFile, "db")
	req.AuthKey = plain
	req.Nonce = 1
	csr, name, peerID, err := s.parseEnrollCSR(req.CSRPEM)
	if err != nil {
		t.Fatal(err)
	}
	if _, status, _, err := s.enroll(req, csr, name, peerID, "127.0.0.1"); err == nil || status != http.StatusConflict {
		t.Fatalf("auth key for a name used by another member: status=%d err=%v", status, err)
	}
	if len(s.Nodes()) != 0 {
		t.Fatal("conflicting auth-key enrollment must not create a node")
	}

	resp := submitLocal(t, s, "db", "")
	pending := s.Pending()
	if len(pending) != 1 || pending[0].Conflict == "" {
		t.Fatalf("pending = %+v, want conflict marker", pending)
	}
	if _, err := s.Approve(resp.ID, nil, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("approve without force: %v", err)
	}
	if _, err := s.Approve(resp.ID, nil, true); err != nil {
		t.Fatalf("approve with force: %v", err)
	}
}

func TestServerRevocations(t *testing.T) {
	s := newTestEnvWithListener(t, false).srv
	revoked, crlNum := s.Revocations()
	if len(revoked) != 0 || crlNum != 0 {
		t.Fatalf("initial revocations = (%v, %d), want empty/0", revoked, crlNum)
	}
	resp := submitLocal(t, s, "node1", "")
	if _, err := s.Approve(resp.ID, nil, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Revoke("node1"); err != nil {
		t.Fatal(err)
	}
	revoked, crlNum = s.Revocations()
	if len(revoked) != 1 || revoked[0].PeerName != "node1" || crlNum <= 0 {
		t.Fatalf("revocations = (%+v, %d), want 1 entry for node1 and crlNum > 0", revoked, crlNum)
	}
	// Mutating the returned slice must not affect server state.
	revoked[0].PeerName = "mutated"
	again, _ := s.Revocations()
	if again[0].PeerName != "node1" {
		t.Fatalf("Revocations returned alias into internal state: %+v", again)
	}
}
