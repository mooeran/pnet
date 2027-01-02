package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"pnet/config"
	"pnet/webui"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
)

const (
	pathInfoRequestLimit  = 1024
	pathInfoReplyLimit    = 16 << 10
	pathInfoMaxCandidates = 16
	pathInfoTimeout       = 3 * time.Second
	pathInfoIdleTimeout   = time.Second
)

var errObservationClosed = errors.New("observation connection closed")

type pathInfoRequest struct {
	PeerID string `json:"peerid"`
}

type pathInfoReply struct {
	Info   *webui.PathInfo `json:"info,omitempty"`
	Denied bool            `json:"denied,omitempty"`
}

type pathInfoFetchKey struct {
	observer peer.ID
	target   peer.ID
}

func (r *nodeRuntime) handlePathInfoStream(s network.Stream) {
	if d := r.diagnostics; d != nil {
		select {
		case d.pathInfoServe <- struct{}{}:
			defer func() { <-d.pathInfoServe }()
		default:
			_ = s.ResetWithError(network.StreamResourceLimitExceeded)
			return
		}
	}
	if err := s.SetDeadline(time.Now().Add(pathInfoTimeout)); err != nil {
		_ = s.Reset()
		return
	}
	c := s.Conn()
	verified, _, err := r.verifyConnectedPeerIdentity(c, c.RemotePeer())
	if err != nil || !verified.Identity.HasRole("config-admin") ||
		r.authorizeInboundCapability(verified.Identity, config.ACLCapControl) != nil {
		defer s.Close()
		_ = s.SetReadDeadline(time.Now().Add(pathInfoIdleTimeout))
		// Let a small in-flight request finish writing before returning the
		// denial. There is no address lookup or other request-dependent work.
		_, _ = io.CopyN(io.Discard, s, pathInfoRequestLimit+1)
		writeJSON(s, pathInfoReply{Denied: true})
		return
	}
	body, err := readPathInfoMessage(s, pathInfoRequestLimit)
	if err != nil {
		_ = s.Reset()
		return
	}
	var req pathInfoRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
		_ = s.Reset()
		return
	}
	id, err := peer.Decode(req.PeerID)
	if err != nil {
		_ = s.Reset()
		return
	}

	info := r.localPathInfo(id)
	payload, err := encodePathInfo(&info)
	if err != nil {
		_ = s.Reset()
		return
	}
	if _, err := s.Write(payload); err != nil {
		_ = s.Reset()
		return
	}
	_ = s.Close()
}

func readPathInfoMessage(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil && int64(len(body)) > limit {
		err = errConnectionsBudgetExceeded
	}
	return body, err
}

func encodePathInfo(info *webui.PathInfo) ([]byte, error) {
	for {
		payload, err := json.Marshal(pathInfoReply{Info: info})
		if err != nil || len(payload) <= pathInfoReplyLimit {
			return payload, err
		}
		info.Truncated = true
		if len(info.Candidates) > 0 {
			info.Candidates = info.Candidates[:len(info.Candidates)-1]
		} else if len(info.Events) > 0 {
			info.Events = info.Events[:len(info.Events)-1]
		} else {
			return nil, errConnectionsBudgetExceeded
		}
	}
}

func (r *nodeRuntime) localPathInfo(id peer.ID) webui.PathInfo {
	info := webui.PathInfo{
		DCUtRHistory: "unknown",
		DialHistory:  "unknown",
		Candidates:   []webui.PathCandidateEvidence{},
		Events:       []webui.PathEventEvidence{},
	}
	seen := make(map[webui.PathCandidateEvidence]bool)
	tcpTargets := make(map[netip.AddrPort]bool)
	add := func(source string, addr ma.Multiaddr) {
		if len(addr) == 0 {
			return
		}
		layer := addressLayer(addr)
		if layer == "tcp" && source != "listening" && len(tcpTargets) < pathInfoMaxCandidates*4 {
			if target, ok := tcpEndpoint(addr); ok {
				tcpTargets[target] = true
			}
		}
		if len(addr.Bytes()) > maxEvidenceAddrBytes {
			info.Truncated = true
			return
		}
		row := webui.PathCandidateEvidence{Source: source, Addr: addr.String(), Transport: layer}
		if len(row.Addr) > maxEvidenceAddrBytes {
			info.Truncated = true
			return
		}
		if seen[row] {
			return
		}
		if len(info.Candidates) == pathInfoMaxCandidates {
			info.Truncated = true
			return
		}
		seen[row] = true
		info.Candidates = append(info.Candidates, row)
	}

	bootGroups, _ := parseBootAddrs(r.cfg.P2P.BootAddrs)
	for _, g := range bootGroups {
		if g.ID == id {
			for _, addr := range g.Addrs {
				add("boot", addr)
			}
		}
	}
	if rec, ok := r.pathInfoRegistryRecord(id); ok {
		source := "registry"
		if gm := r.memberSyncMgr; gm != nil {
			gm.regMu.RLock()
			signed, found := gm.regCache[rec.PeerName]
			gm.regMu.RUnlock()
			if found && signed.Record.PeerID == rec.PeerID && equalStringSlices(signed.Record.Addrs, rec.Addrs) {
				source = "announced"
			}
		}
		for _, raw := range rec.Addrs {
			parsed, err := peer.AddrInfoFromString(raw)
			if err == nil && parsed.ID == id {
				for _, addr := range parsed.Addrs {
					add(source, addr)
				}
			}
		}
	}
	for _, addr := range r.host.Peerstore().Addrs(id) {
		add("peerstore", addr)
	}
	for _, addr := range r.host.Network().ListenAddresses() {
		add("listening", addr)
	}
	for i := range info.Candidates {
		row := &info.Candidates[i]
		if row.Source == "listening" || row.Transport != "ws" && row.Transport != "wss" {
			continue
		}
		a, err := ma.NewMultiaddr(row.Addr)
		if err != nil {
			continue
		}
		if target, ok := tcpEndpoint(a); ok && tcpTargets[target] {
			row.Note = "tcp_same_endpoint"
		}
	}

	if d := r.diagnostics; d != nil {
		d.collectEvents(id, &info)
	}
	return info
}

func (r *nodeRuntime) pathInfoRegistryRecord(id peer.ID) (registryRecord, bool) {
	if r.registry == nil {
		return registryRecord{}, false
	}
	var newest registryRecord
	now := time.Now()
	key := id.String()
	r.registry.mu.RLock()
	defer r.registry.mu.RUnlock()
	for _, rec := range r.registry.records {
		if rec.PeerID != key || (!rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt)) {
			continue
		}
		if newest.PeerID == "" || rec.SeenAt.After(newest.SeenAt) ||
			rec.SeenAt.Equal(newest.SeenAt) && rec.PeerName < newest.PeerName {
			newest = rec
		}
	}
	return newest, newest.PeerID != ""
}

func tcpEndpoint(addr ma.Multiaddr) (netip.AddrPort, bool) {
	ip, err := manet.ToIP(addr)
	if err != nil {
		return netip.AddrPort{}, false
	}
	ipAddr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.AddrPort{}, false
	}
	raw, err := addr.ValueForProtocol(ma.P_TCP)
	if err != nil {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ipAddr.Unmap(), uint16(port)), true
}

func (d *connectionDiagnostics) collectEvents(id peer.ID, info *webui.PathInfo) {
	d.eventMu.Lock()
	defer d.eventMu.Unlock()
	expiry := time.Now().Add(-pathEvidenceTTL)
	sawNative := false
	for _, history := range [][]diagnosticEvent{d.events, d.dialEvents} {
		for _, record := range history {
			if record.peerID != id || record.event.At.Before(expiry) {
				continue
			}
			if record.event.Kind == "dial" || record.event.Kind == "isolated_dial" {
				info.DialHistory = "observed"
			} else {
				info.DCUtRHistory = "observed"
				sawNative = true
			}
			info.Events = append(info.Events, record.event)
		}
	}
	slices.SortStableFunc(info.Events, func(a, b webui.PathEventEvidence) int {
		return b.At.Compare(a.At)
	})
	if len(info.Events) > maxPathEventsPerPeer {
		limit := maxPathEventsPerPeer
		native := func(e webui.PathEventEvidence) bool { return e.Kind != "dial" && e.Kind != "isolated_dial" }
		if sawNative && !slices.ContainsFunc(info.Events[:limit], native) {
			for _, e := range info.Events[limit:] {
				if native(e) {
					info.Events[limit-1] = e
					break
				}
			}
		}
		info.Events = info.Events[:limit]
		info.Truncated = true
	}
}

func (r *nodeRuntime) readPathInfo(ctx context.Context, name string, observer, target peer.ID) (*webui.PathInfo, error) {
	d := r.diagnostics
	if d == nil {
		return r.fetchPathInfo(ctx, name, observer, target)
	}
	if r.host.ID() != observer && !r.currentIdentity().HasRole("config-admin") {
		return nil, webui.ErrForbidden
	}
	return d.pathInfo.read(ctx, pathInfoFetchKey{observer: observer, target: target}, maxPathInfoInFlight, pathInfoTimeout,
		func(ctx context.Context) (*webui.PathInfo, error) {
			return r.fetchPathInfo(ctx, name, observer, target)
		})
}

func (r *nodeRuntime) fetchPathInfo(ctx context.Context, name string, observer, target peer.ID) (*webui.PathInfo, error) {
	if r.host.ID() == observer {
		info := r.localPathInfo(target)
		return &info, nil
	}
	if !r.currentIdentity().HasRole("config-admin") {
		return nil, webui.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, pathInfoTimeout)
	defer cancel()

	// An authenticated snapshot was already collected. Path info uses one
	// currently live observation connection and never resolves or dials.
	var selected network.Conn
	for _, c := range r.host.Network().ConnsToPeer(observer) {
		if c.IsClosed() {
			continue
		}
		if selected == nil || selected.Stat().Limited && !c.Stat().Limited {
			selected = c
		}
	}
	if selected == nil {
		return nil, errObservationClosed
	}
	verified, _, err := r.verifyConnectedPeerIdentity(selected, observer)
	if err != nil || verified.Identity.PeerName != name {
		return nil, fmt.Errorf("observer identity could not be verified")
	}
	stream, err := openDiagnosticStream(ctx, selected, pathInfoProtocolID)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if ok {
			_ = stream.Close()
		} else {
			_ = stream.Reset()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = stream.Reset() })
	defer stop()
	if err := json.NewEncoder(stream).Encode(pathInfoRequest{PeerID: target.String()}); err != nil {
		return nil, err
	}
	if err := stream.CloseWrite(); err != nil {
		return nil, err
	}
	body, err := readPathInfoMessage(stream, pathInfoReplyLimit)
	if err != nil {
		return nil, err
	}
	var reply pathInfoReply
	if err := json.Unmarshal(body, &reply); err != nil {
		return nil, err
	}
	if reply.Denied {
		return nil, webui.ErrForbidden
	}
	if reply.Info == nil {
		return nil, errors.New("path info missing")
	}
	if len(reply.Info.Candidates) > pathInfoMaxCandidates || len(reply.Info.Events) > maxPathEventsPerPeer {
		return nil, errConnectionsBudgetExceeded
	}
	ok = true
	return reply.Info, nil
}
