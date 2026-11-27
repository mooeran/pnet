package service

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urfave/cli/v2"
)

func newPeersApp(configPath string) (*cli.App, *bytes.Buffer) {
	var out bytes.Buffer
	app := &cli.App{
		Name:   "pnet",
		Writer: &out,
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "config", Aliases: []string{"c"}, Value: configPath},
		},
		Commands: []*cli.Command{{
			Name:   "peers",
			Action: RunPeers,
			Flags: []cli.Flag{
				&cli.StringFlag{Name: "config", Aliases: []string{"c"}, Value: configPath},
				&cli.StringFlag{Name: "cert-file"},
				&cli.StringFlag{Name: "key-file"},
				&cli.DurationFlag{Name: "wait", Value: 10 * time.Millisecond},
				&cli.DurationFlag{Name: "timeout", Value: 5 * time.Second},
				&cli.BoolFlag{Name: "json"},
			},
		}},
	}
	return app, &out
}

func writePeersConfig(t *testing.T, bootAddrs []string) string {
	t.Helper()
	dir := t.TempDir()
	var boot string
	for _, a := range bootAddrs {
		boot += "  - " + a + "\n"
	}
	bootField := "  boot_addrs: []\n"
	if len(bootAddrs) > 0 {
		bootField = "  boot_addrs:\n" + boot
	}
	yml := "p2p:\n  ca_files: [/nonexistent/ca.pem]\n  node_cert_file: /nonexistent/cert.pem\n  node_key_file: /nonexistent/key.pem\n" + bootField
	path := filepath.Join(dir, "pnet.yml")
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runPeersCommand(app *cli.App, args ...string) error {
	return app.Run(append([]string{"pnet", "peers"}, args...))
}

func TestRunPeersRootWithoutDaemonErrors(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := writePeersConfig(t, nil)
	app, _ := newPeersApp(configPath)
	err := runPeersCommand(app, "-c", configPath)
	if err == nil {
		t.Fatal("root config without daemon must fail")
	}
	if !strings.Contains(err.Error(), "unavailable for root config") {
		t.Fatalf("want actionable root error, got %v", err)
	}
}

func TestRunPeersDaemonSuccessNoHost(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := writePeersConfig(t, nil)
	want := fixedSnapshot()
	server, err := startPeerStatusServer(configPath, func() peerStatusSnapshot { return want })
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(t.Context())

	app, out := newPeersApp(configPath)
	if err := runPeersCommand(app, "-c", configPath); err != nil {
		t.Fatalf("RunPeers: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "local peername=root") || !strings.Contains(text, "child") {
		t.Fatalf("daemon snapshot not rendered:\n%s", text)
	}
	// The certificate/key files do not exist, so reaching rendering proves no
	// libp2p host or private key was loaded.
}

func TestRunPeersNonRootFallsBack(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := writePeersConfig(t, []string{"/ip4/127.0.0.1/tcp/4101"})
	app, _ := newPeersApp(configPath)
	err := runPeersCommand(app, "-c", configPath)
	// IPC is unavailable and boot_addrs is non-empty, so the fallback must be
	// attempted; it fails on the nonexistent cert, proving fallback ran.
	if err == nil || !strings.Contains(err.Error(), "cert") {
		t.Fatalf("want fallback cert error, got %v", err)
	}
}

func TestRunPeersHardIPCErrorNoFallback(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := writePeersConfig(t, []string{"/ip4/127.0.0.1/tcp/4101"})
	// Publish a record with a wrong protocol version: a hard IPC error that
	// must not be masked by the network fallback.
	statePath := mustStatePath(t, configPath)
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	record, _ := mustMarshalJSON(t, peerStatusEndpoint{Version: 99, Address: "127.0.0.1:1", Token: "x", PID: 1})
	if err := os.WriteFile(statePath, record, 0o600); err != nil {
		t.Fatal(err)
	}
	app, _ := newPeersApp(configPath)
	err := runPeersCommand(app, "-c", configPath)
	if err == nil || !strings.Contains(err.Error(), "version mismatch") {
		t.Fatalf("want surfaced version mismatch, got %v", err)
	}
}

func mustMarshalJSON(t *testing.T, v any) ([]byte, error) {
	t.Helper()
	return json.Marshal(v)
}

func TestRunPeersTruncatedBodyNoFallback(t *testing.T) {
	withPeerStatusCacheDir(t)
	configPath := writePeersConfig(t, []string{"/ip4/127.0.0.1/tcp/4101"})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		// Finish reading the request before answering. Closing early races
		// the client's write and surfaces a connection error instead of the
		// truncated-body read error this test is looking for.
		reader := bufio.NewReader(conn)
		for {
			line, err := reader.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"version\":1,")
	}()
	statePath := mustStatePath(t, configPath)
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	record, err := json.Marshal(peerStatusEndpoint{Version: 1, Address: ln.Addr().String(), Token: "x", PID: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, record, 0o600); err != nil {
		t.Fatal(err)
	}
	app, _ := newPeersApp(configPath)
	err = runPeersCommand(app, "-c", configPath)
	if err == nil || !strings.Contains(err.Error(), "read peer status IPC response") {
		t.Fatalf("want surfaced truncated-body hard error, got %v", err)
	}
}
