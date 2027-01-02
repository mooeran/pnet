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
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	ma "github.com/multiformats/go-multiaddr"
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
			ConnRef:  "0123456789abcdef01234567",
			PairKey:  strings.Repeat("1", 64),
			Limited:  new(bool),
			StreamClasses: &webui.ConnectionStreamClasses{
				Tunnel: webui.DirectionCounts{Outbound: 1},
			},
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

	// The original client only knows the legacy fields, and extended fields
	// round-trip on a new client while remaining absent on a legacy response.
	type legacyRow struct {
		webui.NodeConn
		PeerID  string `json:"peerid"`
		Streams int    `json:"streams"`
	}
	var old struct {
		Snapshot struct {
			Connections []legacyRow `json:"connections"`
		} `json:"snapshot"`
	}
	if err := json.Unmarshal(payload, &old); err != nil || len(old.Snapshot.Connections) != 1 ||
		old.Snapshot.Connections[0].PeerID != snap.Connections[0].PeerID || old.Snapshot.Connections[0].Streams != 2 {
		t.Fatalf("legacy decode: %+v %v", old, err)
	}
	got, err := decodeConnectionsReply(bytes.NewReader(payload), maxConnectionsBytes, maxConnectionsCount)
	if err != nil || got.Snapshot.Connections[0].Limited == nil || *got.Snapshot.Connections[0].Limited ||
		got.Snapshot.Connections[0].StreamClasses.Tunnel.Outbound != 1 {
		t.Fatalf("extended decode: %+v %v", got, err)
	}
	snap.Connections[0].PairKey = strings.Repeat("x", 2048)
	if _, tooLarge := encodeConnectionsReply(snap, 1024); !tooLarge {
		t.Fatal("extended field exceeded wire budget")
	}
}

func TestConnectionRowsRequireUniquePairKeys(t *testing.T) {
	key := func(digit string) string { return strings.Repeat(digit, 64) }
	a := []webui.PeerConnection{
		{ConnRef: "ws-a", PairKey: key("1"), RemoteLayer: "wss", PeerID: "B"},
		{ConnRef: "quic-a", PairKey: key("2"), PeerID: "B"},
		{ConnRef: "relay-a", PairKey: key("3"), PeerID: "B"},
		{ConnRef: "dup-a", PairKey: key("3"), PeerID: "B"},
		{ConnRef: "closed-before-remote-sample", PairKey: key("4"), PeerID: "B"},
		{ConnRef: "unpaired-a", PeerID: "B"},
		{ConnRef: "other-endpoint", PairKey: key("2"), PeerID: "C"},
	}
	b := []webui.PeerConnection{
		{ConnRef: "relay-b", PairKey: key("3"), PeerID: "A"},
		{ConnRef: "quic-b", PairKey: key("2"), PeerID: "A"},
		{ConnRef: "ws-b", PairKey: key("1"), RemoteLayer: "ws", PeerID: "A"},
		{PeerID: "A"},
		{ConnRef: "unrelated-to-observer", PairKey: key("5"), PeerID: "D"},
	}
	aRows, bRows := comparisonRowsTo(a, "B", "", true), comparisonRowsTo(b, "A", "", true)
	rows := compareConnectionRows(aRows, bRows, indexComparisonRows(aRows, a), indexComparisonRows(bRows, b), true)
	if len(rows) != 9 || rows[0].Status != "paired" || rows[0].Note != "ws_tls_boundary" ||
		rows[0].Observer.ConnRef != "ws-a" || rows[0].Target.ConnRef != "ws-b" ||
		rows[0].Observer.PairKey != "" || rows[0].Target.PairKey != "" ||
		rows[1].Status != "duplicate" || rows[1].Target != nil ||
		rows[2].Status != "duplicate" || rows[2].Target != nil ||
		rows[3].Status != "duplicate" || rows[4].Status != "one_sided" ||
		rows[5].Status != "unpaired" || rows[6].Status != "duplicate" || rows[7].Status != "duplicate" ||
		rows[7].Target.ConnRef != "quic-b" || rows[8].Status != "old_peer" {
		t.Fatalf("unexpected connection matching: %+v", rows)
	}
}

type diagnosticFloodConn struct {
	network.Conn
}

func (diagnosticFloodConn) GetStreams() []network.Stream {
	panic("snapshot must not copy a known oversized stream list")
}

func TestConnectionSnapshotStreamAndEventBudgets(t *testing.T) {
	budget := connectionStreamLimit
	classes := streamClasses(diagnosticFloodConn{}, network.ConnStats{NumStreams: connectionStreamLimit + 1}, &budget)
	if !classes.Incomplete || budget != connectionStreamLimit {
		t.Fatalf("stream scan budget: %+v, remaining %d", classes, budget)
	}
	diagnostics := newConnectionDiagnostics()
	remote := peer.ID("peer-one")
	diagnostics.Trace(&holepunch.Event{
		Timestamp: time.Now().UnixNano(),
		Remote:    remote,
		Type:      holepunch.StartHolePunchEvtT,
		Evt:       &holepunch.StartHolePunchEvt{RemoteAddrs: []string{"secret address"}},
	})
	if !diagnostics.relayBusy(remote) {
		t.Fatal("in-progress native punch was missed")
	}
	diagnostics.Trace(&holepunch.Event{
		Timestamp: time.Now().UnixNano(),
		Remote:    remote,
		Type:      holepunch.EndHolePunchEvtT,
		Evt:       &holepunch.EndHolePunchEvt{Success: false, Error: "secret path error"},
	})
	if diagnostics.relayBusy(remote) {
		t.Fatal("finished native punch was marked active")
	}
	addr := ma.StringCast("/ip4/192.0.2.1/udp/1/quic-v1")
	for range maxPathEventsPerPeer + 1 {
		diagnostics.noteDialWithRound(7, remote, addr, "started", nil)
	}
	info := webui.PathInfo{}
	diagnostics.collectEvents(remote, &info)
	wire, err := encodePathInfo(&info)
	if err != nil || !info.Truncated || len(info.Events) != maxPathEventsPerPeer ||
		info.DialHistory != "observed" || info.DCUtRHistory != "observed" ||
		info.Events[0].Round != 7 || info.Events[len(info.Events)-1].Kind != holepunch.EndHolePunchEvtT ||
		bytes.Contains(wire, []byte("secret")) {
		t.Fatalf("path info cap or redaction: %s %v", wire, err)
	}
	for i := range maxPathEvents + 5 {
		diagnostics.noteDial(peer.ID(fmt.Sprintf("fixture-%d", i)), addr, "queued", nil)
	}
	if len(diagnostics.dialEvents) != maxPathEvents || len(diagnostics.events) != 2 {
		t.Fatalf("node event cap: dial=%d native=%d", len(diagnostics.dialEvents), len(diagnostics.events))
	}
}

func TestDiagnosticReadsShareOnlyInflight(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	short, leave := context.WithCancel(ctx)
	defer leave()
	var reads diagnosticReads[string, int]
	type result struct {
		value int
		err   error
	}
	started, release := make(chan struct{}), make(chan struct{})
	first, second := make(chan result, 1), make(chan result, 1)
	fetch := func(ctx context.Context) (int, error) {
		close(started)
		select {
		case <-release:
			return 1, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	go func() {
		value, err := reads.read(short, "fixture", 1, time.Second, fetch)
		first <- result{value, err}
	}()
	<-started
	go func() {
		value, err := reads.read(ctx, "fixture", 1, time.Second, fetch)
		second <- result{value, err}
	}()
	waitUntil(t, time.Second, "shared observer read", func() bool {
		reads.mu.Lock()
		defer reads.mu.Unlock()
		return reads.entries["fixture"].waiters == 2
	})
	leave()
	if got := <-first; !errors.Is(got.err, context.Canceled) {
		t.Fatalf("first caller did not cancel: %+v", got)
	}
	close(release)
	if got := <-second; got.value != 1 || got.err != nil {
		t.Fatalf("remaining caller lost shared result: %+v", got)
	}
	if _, err := reads.read(ctx, "fixture", 1, time.Second, fetch); !errors.Is(err, errComparisonBusy) {
		t.Fatalf("finished data reused within cooldown: %v", err)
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
