package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync/atomic"
	"time"

	"pnet/config"
	"pnet/webui"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
)

const (
	connectionsProtocolID = "/pnet/connections/1.0.0"
	maxConnectionsBytes   = 4 << 20
	maxConnectionsCount   = 16384
)

var (
	errConnectionsBudgetExceeded = errors.New("connections snapshot exceeds byte budget")
	errConnectionsInvalidRow     = errors.New("connections snapshot contains invalid row")
)

// peerConnectionJSONMarshalCalls counts per-item JSON marshals (tests only).
var peerConnectionJSONMarshalCalls atomic.Int64

type cappedWriter struct {
	w     io.Writer
	limit int
	n     int
}

func (cw *cappedWriter) Write(p []byte) (int, error) {
	if cw.n+len(p) > cw.limit {
		return 0, errConnectionsBudgetExceeded
	}
	n, err := cw.w.Write(p)
	cw.n += n
	return n, err
}

func marshalPeerConnectionJSON(item webui.PeerConnection) ([]byte, error) {
	peerConnectionJSONMarshalCalls.Add(1)
	return json.Marshal(item)
}

func peerConnectionRawBytes(item webui.PeerConnection) int {
	return len(item.PeerName) + len(item.PeerID) + len(item.RemoteAddr) + len(item.LocalAddr) +
		len(item.Direction) + len(item.Transport) + len(item.Security) + len(item.Muxer)
}

func writeCapped(cw *cappedWriter, p []byte) error {
	_, err := cw.Write(p)
	return err
}

func writeSnapshotField(cw *cappedWriter, name string, value any, first bool) error {
	if !first {
		if err := writeCapped(cw, []byte(",")); err != nil {
			return err
		}
	}
	nameJSON, err := json.Marshal(name)
	if err != nil {
		return err
	}
	valJSON, err := json.Marshal(value)
	if err != nil {
		return err
	}
	part := append(append(nameJSON, ':'), valJSON...)
	return writeCapped(cw, part)
}

func writeConnectionsReplyJSON(cw *cappedWriter, snapshot webui.NodeConnectionsResponse) error {
	if err := writeCapped(cw, []byte(`{"snapshot":{`)); err != nil {
		return err
	}
	if err := writeSnapshotField(cw, "peername", snapshot.PeerName, true); err != nil {
		return err
	}
	if err := writeSnapshotField(cw, "peerid", snapshot.PeerID, false); err != nil {
		return err
	}
	if err := writeSnapshotField(cw, "collected_at", snapshot.CollectedAt, false); err != nil {
		return err
	}
	if err := writeCapped(cw, []byte(`,"connections":[`)); err != nil {
		return err
	}
	for i, item := range snapshot.Connections {
		remaining := cw.limit - cw.n
		if remaining < 0 {
			remaining = 0
		}
		if peerConnectionRawBytes(item) > remaining {
			return errConnectionsBudgetExceeded
		}
		itemBytes, err := marshalPeerConnectionJSON(item)
		if err != nil {
			return err
		}
		if i > 0 {
			if err := writeCapped(cw, []byte(",")); err != nil {
				return err
			}
		}
		if err := writeCapped(cw, itemBytes); err != nil {
			return err
		}
	}
	if err := writeCapped(cw, []byte(`]}}`)); err != nil {
		return err
	}
	return writeCapped(cw, []byte("\n"))
}

func connectionsReplyHeaderBytes(snapshot webui.NodeConnectionsResponse) int {
	empty := snapshot
	empty.Connections = []webui.PeerConnection{}
	payload, tooLarge := encodeConnectionsReply(empty, maxConnectionsBytes)
	if tooLarge {
		return maxConnectionsBytes + 1
	}
	return len(payload)
}

func connectionItemsSliceCap(limit, connCount int) int {
	capHint := limit / 128
	if capHint > 1024 {
		capHint = 1024
	}
	if capHint < 1 {
		capHint = 1
	}
	if connCount < capHint {
		return connCount
	}
	return capHint
}

// collectConnectionSnapshot builds a snapshot while tracking a conservative
// encoded-size budget for the wire reply.
func (r *nodeRuntime) collectConnectionSnapshot(limit int) (webui.NodeConnectionsResponse, bool) {
	conns := r.host.Network().Conns()
	out := webui.NodeConnectionsResponse{
		PeerName:    r.currentIdentity().PeerName,
		PeerID:      r.host.ID().String(),
		CollectedAt: time.Now(),
		Connections: []webui.PeerConnection{},
	}
	if len(out.PeerName)+len(out.PeerID) > limit {
		return out, true
	}
	budget := connectionsReplyHeaderBytes(out)
	if budget > limit {
		return out, true
	}
	items := make([]webui.PeerConnection, 0, connectionItemsSliceCap(limit, len(conns)))
	for _, conn := range conns {
		if conn == nil || conn.IsClosed() {
			continue
		}
		if len(items) >= maxConnectionsCount {
			return out, true
		}
		stat := conn.Stat()
		item := webui.PeerConnection{
			NodeConn: webui.NodeConn(snapshotConn(conn, stat)),
			PeerID:   conn.RemotePeer().String(),
			OpenedAt: stat.Opened,
			Streams:  stat.NumStreams,
		}
		if r.verifiedPeers != nil {
			if id, ok := r.verifiedPeers.VerifiedIdentity(conn.RemotePeer()); ok {
				item.PeerName = id.PeerName
			}
		}
		remaining := limit - budget
		if peerConnectionRawBytes(item) > remaining {
			return out, true
		}
		itemBytes, err := marshalPeerConnectionJSON(item)
		if err != nil {
			continue
		}
		extra := len(itemBytes)
		if len(items) > 0 {
			extra++
		}
		if budget+extra > limit {
			return out, true
		}
		budget += extra
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.PeerName != b.PeerName {
			return a.PeerName < b.PeerName
		}
		return a.RemoteAddr < b.RemoteAddr
	})
	out.Connections = items
	return out, false
}

// Only live connections belong here. Registry entries are dial candidates.
func (r *nodeRuntime) connectionSnapshot() webui.NodeConnectionsResponse {
	snap, _ := r.collectConnectionSnapshot(maxConnectionsBytes)
	return snap
}

type connectionsReply struct {
	Snapshot *webui.NodeConnectionsResponse `json:"snapshot,omitempty"`
	Denied   bool                           `json:"denied,omitempty"`
	TooLarge bool                           `json:"too_large,omitempty"`
}

func encodeConnectionsReply(snapshot webui.NodeConnectionsResponse, limit int) ([]byte, bool) {
	if len(snapshot.PeerName)+len(snapshot.PeerID) > limit {
		return nil, true
	}
	var buf bytes.Buffer
	cw := &cappedWriter{w: &buf, limit: limit}
	if err := writeConnectionsReplyJSON(cw, snapshot); err != nil {
		if errors.Is(err, errConnectionsBudgetExceeded) {
			return nil, true
		}
		return nil, false
	}
	return buf.Bytes(), false
}

func decodeConnectionsReply(r io.Reader, limit, maxEntries int) (connectionsReply, error) {
	var reply connectionsReply
	reader := &io.LimitedReader{R: r, N: int64(limit)}
	dec := json.NewDecoder(reader)
	mapErr := func(err error) error {
		if errors.Is(err, errConnectionsBudgetExceeded) || errors.Is(err, errConnectionsInvalidRow) {
			return err
		}
		if reader.N == 0 {
			return errConnectionsBudgetExceeded
		}
		return err
	}
	tok, err := dec.Token()
	if err != nil {
		return reply, mapErr(err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return reply, fmt.Errorf("expected object start, got %v", tok)
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return reply, mapErr(err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return reply, fmt.Errorf("expected string key, got %v", keyTok)
		}
		switch key {
		case "denied":
			if err := dec.Decode(&reply.Denied); err != nil {
				return reply, mapErr(err)
			}
		case "too_large":
			if err := dec.Decode(&reply.TooLarge); err != nil {
				return reply, mapErr(err)
			}
		case "snapshot":
			snap, err := decodeConnectionsSnapshot(dec, limit, maxEntries)
			if err != nil {
				return reply, mapErr(err)
			}
			reply.Snapshot = snap
		default:
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return reply, mapErr(err)
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return reply, mapErr(err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return reply, fmt.Errorf("expected object end, got %v", endTok)
	}
	return reply, nil
}

func decodeConnectionsSnapshot(dec *json.Decoder, limit, maxEntries int) (*webui.NodeConnectionsResponse, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("expected snapshot object start, got %v", tok)
	}
	snap := &webui.NodeConnectionsResponse{}
	decodedBudget := 64
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("expected snapshot string key, got %v", keyTok)
		}
		switch key {
		case "peername":
			if err := dec.Decode(&snap.PeerName); err != nil {
				return nil, err
			}
			decodedBudget += len(snap.PeerName)
			if decodedBudget > limit {
				return nil, errConnectionsBudgetExceeded
			}
		case "peerid":
			if err := dec.Decode(&snap.PeerID); err != nil {
				return nil, err
			}
			decodedBudget += len(snap.PeerID)
			if decodedBudget > limit {
				return nil, errConnectionsBudgetExceeded
			}
		case "collected_at":
			if err := dec.Decode(&snap.CollectedAt); err != nil {
				return nil, err
			}
		case "connections":
			arrTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if arrTok == nil {
				snap.Connections = nil
				continue
			}
			if delim, ok := arrTok.(json.Delim); !ok || delim != '[' {
				return nil, fmt.Errorf("expected connections array start, got %v", arrTok)
			}
			snap.Connections = []webui.PeerConnection{}
			for dec.More() {
				if len(snap.Connections) >= maxEntries {
					return nil, errConnectionsBudgetExceeded
				}
				var item webui.PeerConnection
				if err := dec.Decode(&item); err != nil {
					return nil, err
				}
				if item.PeerID == "" || item.RemoteAddr == "" || item.Streams < 0 {
					return nil, errConnectionsInvalidRow
				}
				decodedBudget += 128 + peerConnectionRawBytes(item)
				if decodedBudget > limit {
					return nil, errConnectionsBudgetExceeded
				}
				snap.Connections = append(snap.Connections, item)
			}
			arrEnd, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if delim, ok := arrEnd.(json.Delim); !ok || delim != ']' {
				return nil, fmt.Errorf("expected connections array end, got %v", arrEnd)
			}
		default:
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return nil, err
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return nil, fmt.Errorf("expected snapshot object end, got %v", endTok)
	}
	return snap, nil
}

func connectionsSnapshotTooLarge(name string) error {
	return fmt.Errorf("节点 %s 的连接快照超过 4 MiB", name)
}

// Opening the stream requests only the responder's own snapshot. Never proxy
// requests or apply the bootstrap exception used for config distribution.
func (r *nodeRuntime) handleConnectionsStream(s network.Stream) {
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(syncStreamTimeout))
	verified, _, err := r.verifyConnectedPeerIdentity(s.Conn(), s.Conn().RemotePeer())
	if err != nil || !verified.Identity.HasRole("config-admin") ||
		r.authorizeInboundCapability(verified.Identity, config.ACLCapControl) != nil {
		writeJSON(s, connectionsReply{Denied: true})
		return
	}
	snapshot, tooLarge := r.collectConnectionSnapshot(maxConnectionsBytes)
	if tooLarge {
		writeJSON(s, connectionsReply{TooLarge: true})
		return
	}
	if payload, encTooLarge := encodeConnectionsReply(snapshot, maxConnectionsBytes); encTooLarge {
		writeJSON(s, connectionsReply{TooLarge: true})
		return
	} else if _, err := s.Write(payload); err != nil {
		return
	}
}

func (b *webuiBackend) NodeConnections(ctx context.Context, name string) (webui.NodeConnectionsResponse, error) {
	r := b.runtime
	var empty webui.NodeConnectionsResponse
	if r.host == nil {
		return empty, fmt.Errorf("p2p host is not running")
	}
	local := r.currentIdentity()
	if name == local.PeerName {
		snapshot, tooLarge := r.collectConnectionSnapshot(maxConnectionsBytes)
		if tooLarge {
			return empty, connectionsSnapshotTooLarge(name)
		}
		if _, encTooLarge := encodeConnectionsReply(snapshot, maxConnectionsBytes); encTooLarge {
			return empty, connectionsSnapshotTooLarge(name)
		}
		return snapshot, nil
	}
	if !local.HasRole("config-admin") {
		return empty, fmt.Errorf("%w: 查看远程连接需要 config-admin 角色", webui.ErrForbidden)
	}
	ctx, cancel := context.WithTimeout(ctx, syncStreamTimeout)
	defer cancel()
	id, err := r.connectionTarget(ctx, name)
	if err != nil {
		return empty, err
	}
	ctx = network.WithAllowLimitedConn(ctx, "connection diagnostics")
	s, err := r.host.NewStream(ctx, id, connectionsProtocolID)
	if err != nil {
		return empty, fmt.Errorf("无法查询 %s，请检查节点可达性及版本支持情况 (%w)", name, err)
	}
	defer s.Close()
	deadline, _ := ctx.Deadline()
	_ = s.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = s.Reset() })
	defer stop()

	verified, _, err := r.verifyConnectedPeerIdentity(s.Conn(), id)
	if err != nil || verified.Identity.PeerName != name {
		return empty, fmt.Errorf("无法验证节点 %s 的身份", name)
	}
	reply, err := decodeConnectionsReply(s, maxConnectionsBytes, maxConnectionsCount)
	if err != nil {
		if errors.Is(err, errConnectionsBudgetExceeded) {
			return empty, connectionsSnapshotTooLarge(name)
		}
		if errors.Is(err, errConnectionsInvalidRow) {
			return empty, fmt.Errorf("节点 %s 返回的连接快照无效", name)
		}
		return empty, fmt.Errorf("读取 %s 的连接快照失败 (%w)", name, err)
	}
	if reply.Denied {
		return empty, fmt.Errorf("%w: 目标节点拒绝查询，请检查 config-admin 角色和 control 权限", webui.ErrForbidden)
	}
	if reply.TooLarge {
		return empty, connectionsSnapshotTooLarge(name)
	}
	snap := reply.Snapshot
	if snap == nil || snap.PeerID != id.String() || snap.PeerName != name || snap.CollectedAt.IsZero() || snap.Connections == nil {
		return empty, fmt.Errorf("节点 %s 返回的连接快照无效", name)
	}
	return *snap, nil
}

func (r *nodeRuntime) connectionTarget(ctx context.Context, name string) (peer.ID, error) {
	// A live peer may not have published a registry record yet.
	if r.verifiedPeers != nil {
		for _, id := range r.host.Network().Peers() {
			if identity, ok := r.verifiedPeers.VerifiedIdentity(id); ok && identity.PeerName == name {
				return id, nil
			}
		}
	}
	resolved, err := r.resolvePeer(ctx, name)
	if err != nil {
		return "", err
	}
	id, err := peer.Decode(resolved.PeerID)
	if err != nil {
		return "", err
	}
	info, err := decodeAddrInfo(id, resolved.Addrs)
	if err != nil {
		return "", err
	}
	r.host.Peerstore().AddAddrs(id, info.Addrs, peerstore.TempAddrTTL)
	return id, nil
}
