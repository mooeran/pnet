package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"pnet/enroll"
)

func TestEnrollRenameAdminIPCSuccess(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "pnet.yml")
	if err := os.WriteFile(configPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldCache := peerStatusUserCacheDir
	peerStatusUserCacheDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { peerStatusUserCacheDir = oldCache })

	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enroll.AdminPathPrefix+"rename-peer" {
			http.NotFound(w, r)
			return
		}
		var req enroll.AdminRenamePeerRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if req.PeerName != "from" || req.NewPeerName != "to" {
			http.Error(w, "unexpected body", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(enroll.NodeRecord{PeerName: "to", Status: enroll.NodeActive})
	}))
	defer admin.Close()

	statePath, err := peerStatusStatePath(configPath)
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(peerStatusEndpoint{
		Version: peerStatusIPCVersion,
		Address: admin.Listener.Addr().String(),
		Token:   "tok",
		PID:     os.Getpid(),
	})
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, rec, 0o600); err != nil {
		t.Fatal(err)
	}

	var out enroll.NodeRecord
	if err := EnrollAdminRequest(context.Background(), configPath, http.MethodPost, "rename-peer",
		enroll.AdminRenamePeerRequest{PeerName: "from", NewPeerName: "to"}, &out); err != nil {
		t.Fatal(err)
	}
	if out.PeerName != "to" {
		t.Fatalf("record = %+v", out)
	}
}
