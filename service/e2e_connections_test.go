//go:build e2e

package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"pnet/config"
	"pnet/webui"
)

func TestNodeConnectionsFromRemotePerspective(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := func(name string, boot ...string) *nodeHandle {
		cfg := &config.Config{}
		configureE2ECerts(cfg, name)
		if name == "admin" {
			cfg.P2P.NodeCertFile, cfg.P2P.NodeKeyFile = issueE2ENodeCert(t, t.TempDir(), name,
				e2eCertPath("ca.crt"), e2eCertPath("ca.key"), []string{"pnet-e2e"}, []string{"config-admin"})
		}
		cfg.P2P.ListenAddrs = []string{"/ip4/127.0.0.1/tcp/0"}
		cfg.P2P.BootAddrs = boot
		h := buildNodeHandle(t, cfg, projectRoot(t))
		t.Cleanup(h.close)
		h.mustStart(t, ctx)
		return h
	}
	admin := start("admin")
	ui := &webuiBackend{runtime: admin.runtime}
	empty, err := ui.NodeConnections(ctx, "admin")
	if err != nil || empty.Connections == nil || len(empty.Connections) != 0 {
		t.Fatalf("local snapshot = %+v, %v", empty, err)
	}

	a := start("node1", addrInfoToStrings(admin.libp2pHost)...)
	b := start("node2", addrInfoToStrings(a.libp2pHost)...)
	waitForRegistryRecord(t, a.runtime.registry, "node2", 5*time.Second)
	snap, err := ui.NodeConnections(ctx, "node1")
	if err != nil {
		t.Fatal(err)
	}
	if snap.PeerName != "node1" || len(snap.Connections) != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	for _, c := range snap.Connections {
		if c.OpenedAt.IsZero() || c.RemoteAddr == "" || c.LocalAddr == "" || c.Transport != "tcp" {
			t.Fatalf("missing connection details: %+v", c)
		}
		switch c.PeerName {
		case "node2":
			if c.Direction != "Inbound" || c.PeerID != b.libp2pHost.ID().String() {
				t.Fatalf("node2 connection: %+v", c)
			}
		case "admin":
			if c.Direction != "Outbound" {
				t.Fatalf("admin connection: %+v", c)
			}
		default:
			t.Fatalf("unexpected peer: %+v", c)
		}
	}
	local, err := ui.NodeConnections(ctx, "admin")
	if err != nil || len(local.Connections) != 1 || local.Connections[0].PeerName != "node1" {
		t.Fatalf("query dialed an unrelated peer: %+v %v", local, err)
	}

	// Query a mesh-only peer using addresses learned from node1.
	waitForRegistryRecord(t, admin.runtime.registry, "node2", 5*time.Second)
	remote, err := ui.NodeConnections(ctx, "node2")
	if err != nil || remote.PeerID != b.libp2pHost.ID().String() || len(remote.Connections) != 2 {
		t.Fatalf("registry query: %+v %v", remote, err)
	}

	regular := &webuiBackend{runtime: b.runtime}
	if _, err := regular.NodeConnections(ctx, "node1"); !errors.Is(err, webui.ErrForbidden) {
		t.Fatalf("non-admin query: %v", err)
	}
	// The protocol handler must enforce the role independently of the Web UI.
	s, err := b.libp2pHost.NewStream(ctx, a.libp2pHost.ID(), connectionsProtocolID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(3 * time.Second))
	var reply connectionsReply
	if err := json.NewDecoder(s).Decode(&reply); err != nil || !reply.Denied || reply.Snapshot != nil {
		t.Fatalf("non-admin stream: %+v %v", reply, err)
	}

	// A boot peer can still participate in config sync, but diagnostics
	// require explicit control access when an ACL is configured.
	a.runtime.policyMu.Lock()
	a.runtime.acl = &config.ACLConfig{DefaultPolicy: config.ACLDefaultDeny}
	a.runtime.policyMu.Unlock()
	if _, err := ui.NodeConnections(ctx, "node1"); !errors.Is(err, webui.ErrForbidden) {
		t.Fatalf("control denied: %v", err)
	}

	admin.runtime.registry.upsert(registryRecord{
		PeerName: "spoofed",
		PeerID:   a.libp2pHost.ID().String(),
		Addrs:    addrInfoToStrings(a.libp2pHost),
	})
	waitForRegistryRecord(t, admin.runtime.registry, "spoofed", 5*time.Second)
	if _, err := ui.NodeConnections(ctx, "spoofed"); err == nil ||
		!strings.Contains(err.Error(), "无法验证节点 spoofed 的身份") {
		t.Fatalf("registry spoof: %v", err)
	}
}
