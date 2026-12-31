package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pnet/pki"
	"pnet/webui"

	"github.com/libp2p/go-libp2p/core/network"
)

func TestEncodeConnectionsReplyWireCompat(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	snap := webui.NodeConnectionsResponse{
		PeerName: "edge lab ", PeerID: "12D3KooWExamplePeerIDExamplePeerIDEx",
		CollectedAt: now,
		Connections: []webui.PeerConnection{{
			PeerName: "peer-b", PeerID: "12D3KooWOther", Streams: 2,
			NodeConn: webui.NodeConn{
				RemoteAddr: "/ip4/203.0.113.1/tcp/4001",
				LocalAddr:  "/ip4/203.0.113.2/tcp/4002",
				Direction:  "Outbound", Transport: "tcp", Security: "tls", Muxer: "yamux",
			},
			OpenedAt: now,
		}},
	}
	payload, tooLarge := encodeConnectionsReply(snap, maxConnectionsBytes)
	if tooLarge {
		t.Fatal("unexpected tooLarge")
	}
	want, err := json.Marshal(connectionsReply{Snapshot: &snap})
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if !bytes.Equal(payload, want) {
		t.Fatalf("wire mismatch\n got %s\nwant %s", payload, want)
	}
}

func TestEncodeConnectionsReplyStopsBeforeMarshalingAllEntries(t *testing.T) {
	peerConnectionJSONMarshalCalls.Store(0)
	const n = 5000
	items := make([]webui.PeerConnection, n)
	for i := range items {
		items[i] = webui.PeerConnection{
			PeerID: strings.Repeat("p", 80),
			NodeConn: webui.NodeConn{
				RemoteAddr: "/ip4/203.0.113.1/tcp/4001",
				LocalAddr:  "/ip4/203.0.113.2/tcp/4002",
				Direction:  "Outbound",
				Transport:  "tcp",
			},
		}
	}
	snap := webui.NodeConnectionsResponse{
		PeerName: "node", PeerID: "id", CollectedAt: time.Now(), Connections: items,
	}
	_, tooLarge := encodeConnectionsReply(snap, 1024)
	if !tooLarge {
		t.Fatal("expected tooLarge")
	}
	calls := peerConnectionJSONMarshalCalls.Load()
	if calls >= n {
		t.Fatalf("marshaled all %d connections (%d calls)", n, calls)
	}
	if calls > 64 {
		t.Fatalf("expected early stop with few marshals, got %d", calls)
	}
}

func TestEncodeConnectionsReplyStreamingTooLarge(t *testing.T) {
	snap := webui.NodeConnectionsResponse{
		PeerID:      "id",
		CollectedAt: time.Now(),
		Connections: []webui.PeerConnection{},
		PeerName:    strings.Repeat("x", 64<<10),
	}
	if _, tooLarge := encodeConnectionsReply(snap, 1024); !tooLarge {
		t.Fatal("expected streaming encode to report too large")
	}
	payload, tooLarge := encodeConnectionsReply(webui.NodeConnectionsResponse{
		PeerName: "small", PeerID: "id", CollectedAt: time.Now(),
		Connections: []webui.PeerConnection{},
	}, maxConnectionsBytes)
	if tooLarge || len(payload) == 0 || payload[len(payload)-1] != '\n' {
		t.Fatalf("small snapshot: tooLarge=%v len=%d", tooLarge, len(payload))
	}
}

func TestCollectConnectionSnapshotStopsEarly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "conn-test-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	aCert := filepath.Join(dir, "a.crt")
	aKey := filepath.Join(dir, "a.key")
	bCert := filepath.Join(dir, "b.crt")
	bKey := filepath.Join(dir, "b.key")
	if _, err := pki.IssueNodeCert(aKey, aCert, "node-a", []string{"ops"}, caCert, caKey, 1, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.IssueNodeCert(bKey, bCert, "node-b", []string{"ops"}, caCert, caKey, 2, nil); err != nil {
		t.Fatal(err)
	}
	aRT, _, _ := startACLTestNode(t, ctx, caCert, aCert, aKey, "", "", nil, nil)
	bRT, _, bInfo := startACLTestNode(t, ctx, caCert, bCert, bKey, "", "", nil, nil)
	_ = bRT
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	if err := aRT.host.Connect(dialCtx, bInfo); err != nil {
		dialCancel()
		t.Fatal(err)
	}
	dialCancel()
	waitUntil(t, 3*time.Second, "a sees b", func() bool {
		return len(aRT.host.Network().Conns()) > 0
	})

	empty := webui.NodeConnectionsResponse{
		PeerName: aRT.currentIdentity().PeerName, PeerID: aRT.host.ID().String(),
		CollectedAt: time.Now(), Connections: []webui.PeerConnection{},
	}
	limit := connectionsReplyHeaderBytes(empty) + 1
	snap, tooLarge := aRT.collectConnectionSnapshot(limit)
	if !tooLarge {
		t.Fatalf("expected early collection stop, got %d connections", len(snap.Connections))
	}
	if len(snap.Connections) != 0 {
		t.Fatalf("expected no connections when budget allows only base metadata, got %d", len(snap.Connections))
	}
}

func TestNodeConnectionsLocalEnforcesBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "conn-test-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	localCert := filepath.Join(dir, "local.crt")
	localKey := filepath.Join(dir, "local.key")
	if _, err := pki.IssueNodeCert(localKey, localCert, "local", []string{"ops"}, caCert, caKey, 1, []string{"config-admin"}); err != nil {
		t.Fatal(err)
	}

	localRT, _, _ := startACLTestNode(t, ctx, caCert, localCert, localKey, "", "", nil, nil)
	longName := strings.Repeat("n", maxConnectionsBytes-128)
	id := localRT.currentIdentity()
	id.PeerName = longName
	localRT.updateLocalIdentity(id)
	ui := &webuiBackend{runtime: localRT}
	_, err := ui.NodeConnections(ctx, longName)
	if err == nil || !strings.Contains(err.Error(), "超过 4 MiB") {
		t.Fatalf("local NodeConnections budget: %v", err)
	}
}

func TestSendResolveRequestRejectsOversizedResponse(t *testing.T) {
	prefix := `{"found":false,"error":"`
	padding := int(maxResolveResponseBytes) - len(prefix)
	if padding < 0 {
		t.Fatal("prefix longer than resolve response budget")
	}
	payload := prefix + strings.Repeat("a", padding)
	_, err := decodeResolveResponse(strings.NewReader(payload))
	if err == nil {
		t.Fatal("expected error for oversized resolve response")
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("%d", maxResolveResponseBytes)) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNodeConnectionsClientTooLargeIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "conn-test-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	adminCert := filepath.Join(dir, "admin.crt")
	adminKey := filepath.Join(dir, "admin.key")
	targetCert := filepath.Join(dir, "target.crt")
	targetKey := filepath.Join(dir, "target.key")
	if _, err := pki.IssueNodeCert(adminKey, adminCert, "admin", []string{"ops"}, caCert, caKey, 1, []string{"config-admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.IssueNodeCert(targetKey, targetCert, "target", []string{"ops"}, caCert, caKey, 2, nil); err != nil {
		t.Fatal(err)
	}

	targetRT, _, targetInfo := startACLTestNode(t, ctx, caCert, targetCert, targetKey, "", "", nil, nil)
	targetRT.host.SetStreamHandler(connectionsProtocolID, func(s network.Stream) {
		defer s.Close()
		writeJSON(s, connectionsReply{TooLarge: true})
	})

	adminRT, _, _ := startACLTestNode(t, ctx, caCert, adminCert, adminKey, "", "", nil, nil)
	ui := &webuiBackend{runtime: adminRT}
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	if err := adminRT.host.Connect(dialCtx, targetInfo); err != nil {
		dialCancel()
		t.Fatal(err)
	}
	dialCancel()

	_, err := ui.NodeConnections(ctx, "target")
	if err == nil || !strings.Contains(err.Error(), "超过 4 MiB") {
		t.Fatalf("NodeConnections too_large: %v", err)
	}
}

func TestDecodeConnectionsReplyRejectsInvalidAndOversizedRows(t *testing.T) {
	// Missing required fields (peerid/remote_addr) rejected immediately.
	invalidRows := `{"snapshot":{"peername":"n","peerid":"p","collected_at":"2026-01-02T03:04:05Z","connections":[{},{},{}]}}`
	if _, err := decodeConnectionsReply(strings.NewReader(invalidRows), maxConnectionsBytes, maxConnectionsCount); !errors.Is(err, errConnectionsInvalidRow) {
		t.Fatalf("invalid rows err = %v, want errConnectionsInvalidRow", err)
	}

	// Valid minimal rows exceeding maxEntries.
	row := `{"peerid":"p","remote_addr":"/ip4/203.0.113.1/tcp/4001"}`
	manyRows := `{"snapshot":{"peername":"n","peerid":"p","collected_at":"2026-01-02T03:04:05Z","connections":[` +
		strings.Repeat(row+",", 9) + row + `]}}`
	if _, err := decodeConnectionsReply(strings.NewReader(manyRows), maxConnectionsBytes, 5); !errors.Is(err, errConnectionsBudgetExceeded) {
		t.Fatalf("maxEntries err = %v, want errConnectionsBudgetExceeded", err)
	}

	// Valid minimal rows fitting wire bytes but exceeding decodedBudget.
	budgetRows := `{"snapshot":{"peername":"n","peerid":"p","collected_at":"2026-01-02T03:04:05Z","connections":[` +
		strings.Repeat(row+",", 5) + row + `]}}`
	if len(budgetRows) >= 512 {
		t.Fatalf("expected budgetRows wire size < 512, got %d", len(budgetRows))
	}
	if _, err := decodeConnectionsReply(strings.NewReader(budgetRows), 512, maxConnectionsCount); !errors.Is(err, errConnectionsBudgetExceeded) {
		t.Fatalf("decodedBudget err = %v, want errConnectionsBudgetExceeded", err)
	}

	// Valid snapshot, denied, and too_large payloads decode cleanly.
	validSnap := `{"snapshot":{"peername":"n","peerid":"p","collected_at":"2026-01-02T03:04:05Z","connections":[` + row + `]}}`
	reply, err := decodeConnectionsReply(strings.NewReader(validSnap), maxConnectionsBytes, maxConnectionsCount)
	if err != nil || reply.Snapshot == nil || len(reply.Snapshot.Connections) != 1 || reply.Snapshot.Connections[0].PeerID != "p" {
		t.Fatalf("valid snapshot: reply=%+v err=%v", reply, err)
	}
	deniedReply, err := decodeConnectionsReply(strings.NewReader(`{"denied":true}`), maxConnectionsBytes, maxConnectionsCount)
	if err != nil || !deniedReply.Denied || deniedReply.Snapshot != nil {
		t.Fatalf("denied reply: reply=%+v err=%v", deniedReply, err)
	}
	tooLargeReply, err := decodeConnectionsReply(strings.NewReader(`{"too_large":true}`), maxConnectionsBytes, maxConnectionsCount)
	if err != nil || !tooLargeReply.TooLarge || tooLargeReply.Snapshot != nil {
		t.Fatalf("too_large reply: reply=%+v err=%v", tooLargeReply, err)
	}
}

func TestNodeConnectionsClientRejectsInvalidRowIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "conn-test-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	adminCert := filepath.Join(dir, "admin.crt")
	adminKey := filepath.Join(dir, "admin.key")
	targetCert := filepath.Join(dir, "target.crt")
	targetKey := filepath.Join(dir, "target.key")
	if _, err := pki.IssueNodeCert(adminKey, adminCert, "admin", []string{"ops"}, caCert, caKey, 1, []string{"config-admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.IssueNodeCert(targetKey, targetCert, "target", []string{"ops"}, caCert, caKey, 2, nil); err != nil {
		t.Fatal(err)
	}

	targetRT, _, targetInfo := startACLTestNode(t, ctx, caCert, targetCert, targetKey, "", "", nil, nil)
	targetRT.host.SetStreamHandler(connectionsProtocolID, func(s network.Stream) {
		defer s.Close()
		_, _ = fmt.Fprintf(s, `{"snapshot":{"peername":"target","peerid":%q,"collected_at":"2026-01-02T03:04:05Z","connections":[{}]}}`+"\n", targetInfo.ID.String())
	})

	adminRT, _, _ := startACLTestNode(t, ctx, caCert, adminCert, adminKey, "", "", nil, nil)
	ui := &webuiBackend{runtime: adminRT}
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	if err := adminRT.host.Connect(dialCtx, targetInfo); err != nil {
		dialCancel()
		t.Fatal(err)
	}
	dialCancel()

	_, err := ui.NodeConnections(ctx, "target")
	if err == nil || !strings.Contains(err.Error(), "返回的连接快照无效") {
		t.Fatalf("NodeConnections invalid row: %v", err)
	}
}
