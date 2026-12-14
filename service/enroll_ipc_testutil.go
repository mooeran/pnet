package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// InstallEnrollAdminIPCStub points the daemon enroll-admin IPC at handler.
func InstallEnrollAdminIPCStub(t *testing.T, configPath string, handler http.Handler) {
	t.Helper()
	dir := t.TempDir()
	old := peerStatusUserCacheDir
	peerStatusUserCacheDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { peerStatusUserCacheDir = old })

	admin := httptest.NewServer(handler)
	t.Cleanup(admin.Close)

	statePath, err := peerStatusStatePath(configPath)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := json.Marshal(peerStatusEndpoint{
		Version: peerStatusIPCVersion,
		Address: admin.Listener.Addr().String(),
		Token:   "test-token",
		PID:     os.Getpid(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, rec, 0o600); err != nil {
		t.Fatal(err)
	}
}
