package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"

	"pnet/enroll"
)

const maxEnrollAdminResponse = 4 << 20

// EnrollAdminRequest calls an enroll admin operation on the daemon started
// with configPath, through its loopback status endpoint. The caller must run
// as the same OS user as the daemon (the endpoint token is in a 0600 file in
// that user's cache dir).
func EnrollAdminRequest(ctx context.Context, configPath, method, op string, body, out any) error {
	statePath, err := peerStatusStatePath(configPath)
	if err != nil {
		return err
	}
	record, err := readPeerStatusEndpoint(statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no running pnet daemon found for %s (run as the daemon's user)", configPath)
		}
		return err
	}
	if record.Version != peerStatusIPCVersion {
		return fmt.Errorf("daemon IPC version mismatch: state=%d supported=%d", record.Version, peerStatusIPCVersion)
	}
	host, _, err := net.SplitHostPort(record.Address)
	if err != nil {
		return fmt.Errorf("invalid daemon address %q: %w", record.Address, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("daemon address %q is not loopback", record.Address)
	}
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+record.Address+enroll.AdminPathPrefix+op, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+record.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("daemon request failed: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxEnrollAdminResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound && !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		return fmt.Errorf("enroll_server is not enabled on this daemon")
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s", e.Error)
		}
		return fmt.Errorf("daemon returned HTTP %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}
