package service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"pnet/tunnel"
	"pnet/vpn"
	"pnet/webui"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

const (
	connPairProtocolID = "/pnet/conn-pair/1.0.0"
	pathInfoProtocolID = "/pnet/path-info/1.0.0"

	connPairTimeout       = 2 * time.Second
	connPairConcurrency   = 4
	connPairQueueSize     = 64
	connPairNonceSize     = 16
	connectionStreamLimit = 4096
	maxPathEvents         = 512
	maxPathEventsPerPeer  = 16
	pathEvidenceTTL       = 30 * time.Minute
	maxEvidenceAddrBytes  = 384
)

type diagnosticConnState struct {
	conn          network.Conn
	pair          string
	pairStatus    string
	business      webui.ConnectionBusiness
	diagObserved  bool
	pairAttempted bool
}

type diagnosticEvent struct {
	peerID peer.ID
	event  webui.PathEventEvidence
}

type connectionDiagnostics struct {
	instance [16]byte
	queue    chan network.Conn
	slots    chan struct{}

	mu          sync.Mutex
	connections map[string]*diagnosticConnState
	eventMu     sync.Mutex
	events      []diagnosticEvent
	dialEvents  []diagnosticEvent

	snapshots     diagnosticReads[string, webui.NodeConnectionsResponse]
	pathInfo      diagnosticReads[pathInfoFetchKey, *webui.PathInfo]
	pathInfoServe chan struct{}
	snapshotServe chan struct{}
}

func newConnectionDiagnostics() *connectionDiagnostics {
	d := &connectionDiagnostics{
		queue:         make(chan network.Conn, connPairQueueSize),
		slots:         make(chan struct{}, connPairConcurrency),
		connections:   make(map[string]*diagnosticConnState),
		pathInfoServe: make(chan struct{}, maxPathInfoInFlight),
		snapshotServe: make(chan struct{}, maxComparisonInFlight),
	}
	_, _ = rand.Read(d.instance[:])
	return d
}

func (d *connectionDiagnostics) ref(c network.Conn) string {
	if d == nil || c == nil {
		return ""
	}
	h := sha256.New()
	h.Write(d.instance[:])
	h.Write([]byte(c.ID()))
	return hex.EncodeToString(h.Sum(nil)[:12])
}

// The caller holds d.mu.
func (d *connectionDiagnostics) state(c network.Conn) *diagnosticConnState {
	if c == nil || c.IsClosed() {
		return nil
	}
	key := c.ID()
	if state := d.connections[key]; state != nil {
		return state
	}
	if len(d.connections) >= maxConnectionsCount+32 {
		return nil
	}
	state := &diagnosticConnState{conn: c}
	d.connections[key] = state
	return state
}

func (d *connectionDiagnostics) forget(c network.Conn) {
	if d == nil || c == nil {
		return
	}
	d.mu.Lock()
	delete(d.connections, c.ID())
	d.mu.Unlock()
}

func (d *connectionDiagnostics) sweepClosed() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for key, s := range d.connections {
		if s.conn.IsClosed() {
			delete(d.connections, key)
		}
	}
}

func (d *connectionDiagnostics) connectionState(c network.Conn) diagnosticConnState {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s := d.connections[c.ID()]; s != nil {
		return *s
	}
	return diagnosticConnState{}
}

func (d *connectionDiagnostics) markDiagnostic(c network.Conn) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if s := d.state(c); s != nil {
		s.diagObserved = true
	}
}

func (d *connectionDiagnostics) startPair(c network.Conn, inbound bool) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.state(c)
	if s == nil || s.pair != "" || s.pairAttempted {
		return false
	}
	if s.pairStatus != "" && (!inbound || s.pairStatus != "unsupported" && s.pairStatus != "queue_full") {
		return false
	}
	s.pairAttempted = true
	s.pairStatus = "pending"
	return true
}

func (d *connectionDiagnostics) observePairSupport(c network.Conn, status string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s := d.state(c); s != nil && s.pair == "" && s.pairStatus == "" {
		s.pairStatus = status
	}
}

func (d *connectionDiagnostics) endPair(c network.Conn, status string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s := d.connections[c.ID()]; s != nil && !c.IsClosed() && s.pair == "" {
		s.pairStatus = status
	}
}

func (d *connectionDiagnostics) bind(c network.Conn, key string) bool {
	if d == nil || !validPairKey(key) {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.state(c)
	if s == nil || s.pair != "" {
		return false
	}
	s.pair = key
	s.pairStatus = "paired"
	return true
}

func validPairKey(key string) bool {
	if len(key) != 4*connPairNonceSize {
		return false
	}
	var scratch [2 * connPairNonceSize]byte
	_, err := hex.Decode(scratch[:], []byte(key))
	return err == nil
}

func countDirection(c *webui.DirectionCounts, dir network.Direction, change int) {
	switch dir {
	case network.DirInbound:
		c.Inbound += change
	case network.DirOutbound:
		c.Outbound += change
	default:
		c.Unknown += change
	}
}

func (d *connectionDiagnostics) trackBusiness(stream network.Stream) func() {
	if d == nil || (stream.Protocol() != tunnel.ProtocolID && stream.Protocol() != vpn.ProtocolID) {
		return func() {}
	}
	conn := stream.Conn()
	direction := stream.Stat().Direction
	now := time.Now()
	d.mu.Lock()
	s := d.state(conn)
	if s == nil {
		d.mu.Unlock()
		return func() {}
	}
	counter := &s.business.Tunnel
	if stream.Protocol() == vpn.ProtocolID {
		counter = &s.business.VPN
	}
	countDirection(counter, direction, 1)
	s.business.LastSuccess = now
	if direction == network.DirOutbound {
		s.business.LastOutbound = now
	}
	d.mu.Unlock()
	return sync.OnceFunc(func() {
		d.mu.Lock()
		countDirection(counter, direction, -1)
		d.mu.Unlock()
	})
}

// addressLayer describes only the multiaddr components visible to this endpoint.
func addressLayer(addr ma.Multiaddr) string {
	var tcp, quic, ws, tls, wss, circuit, webtransport bool
	for _, c := range addr {
		switch c.Protocol().Code {
		case ma.P_CIRCUIT:
			circuit = true
		case ma.P_WSS:
			wss = true
		case ma.P_WS:
			ws = true
		case ma.P_TLS:
			tls = true
		case ma.P_QUIC_V1:
			quic = true
		case ma.P_WEBTRANSPORT:
			webtransport = true
		case ma.P_TCP:
			tcp = true
		}
	}
	switch {
	case circuit:
		return "relay"
	case quic && (ws || wss || tls || tcp || webtransport):
		return "unknown"
	case quic:
		return "quic-v1"
	case wss && ws:
		return "unknown"
	case wss || ws && tls:
		return "wss"
	case ws:
		return "ws"
	case tcp:
		return "tcp"
	default:
		return "unknown"
	}
}

func connectionAddressLayer(addr ma.Multiaddr, reported string) string {
	layer := addressLayer(addr)
	if layer == "relay" || reported == "" {
		return layer
	}
	switch reported {
	case "websocket":
		if layer != "ws" && layer != "wss" {
			return "unknown"
		}
	case "tcp", "quic-v1":
		if layer != reported {
			return "unknown"
		}
	case "p2p-circuit":
		return "unknown"
	}
	return layer
}

func streamClasses(c network.Conn, stat network.ConnStats, remaining *int) *webui.ConnectionStreamClasses {
	result := &webui.ConnectionStreamClasses{}
	if stat.NumStreams > *remaining || *remaining == 0 {
		result.Incomplete = true
		return result
	}
	streams := c.GetStreams()
	if len(streams) > *remaining {
		result.Incomplete = true
		*remaining = 0
		return result
	}
	*remaining -= len(streams)
	for _, s := range streams {
		var counts *webui.DirectionCounts
		switch proto := s.Protocol(); {
		case proto == "":
			counts = &result.Negotiating
		case proto == tunnel.ProtocolID:
			counts = &result.Tunnel
		case proto == vpn.ProtocolID:
			counts = &result.VPN
		case proto == connectionsProtocolID || proto == connPairProtocolID || proto == pathInfoProtocolID ||
			strings.HasPrefix(string(proto), "/pnet/path-"):
			counts = &result.Diagnostics
		case strings.HasPrefix(string(proto), "/pnet/") || strings.HasPrefix(string(proto), "/ipfs/id/") ||
			strings.HasPrefix(string(proto), "/ipfs/id/push/") || strings.HasPrefix(string(proto), "/libp2p/") ||
			proto == "/ipfs/ping/1.0.0":
			counts = &result.Control
		default:
			counts = &result.Other
		}
		countDirection(counts, s.Stat().Direction, 1)
	}
	return result
}
