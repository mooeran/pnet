package service

import (
	"slices"
	"strings"
	"time"

	"pnet/webui"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	ma "github.com/multiformats/go-multiaddr"
)

func (d *connectionDiagnostics) Trace(evt *holepunch.Event) {
	if d == nil || evt == nil || evt.Remote == "" {
		return
	}
	event := webui.PathEventEvidence{
		At:   time.Unix(0, evt.Timestamp),
		Kind: evt.Type,
	}
	switch e := evt.Evt.(type) {
	case *holepunch.DirectDialEvt:
		event.Result = eventOutcome(e.Success)
		event.ElapsedMS = e.EllapsedTime.Milliseconds()
	case *holepunch.ProtocolErrorEvt:
		event.Result = "protocol_error"
	case *holepunch.StartHolePunchEvt:
		event.Result = "started"
	case *holepunch.HolePunchAttemptEvt:
		event.Result = "attempt"
		event.Attempt = e.Attempt
	case *holepunch.EndHolePunchEvt:
		event.Result = eventOutcome(e.Success)
		event.ElapsedMS = e.EllapsedTime.Milliseconds()
	default:
		return
	}
	d.addEvent(evt.Remote, event)
}

func eventOutcome(success bool) string {
	if success {
		return "success"
	}
	return "failed"
}

func (d *connectionDiagnostics) noteDial(id peer.ID, addr ma.Multiaddr, result string, c network.Conn) {
	d.noteDialWithRound(0, id, addr, result, c)
}

func (d *connectionDiagnostics) noteDialWithRound(round uint64, id peer.ID, addr ma.Multiaddr, result string, c network.Conn) {
	if d == nil || id == "" {
		return
	}
	switch result {
	case "connected", "boot_input", "boot_attempt", "already_connected", "eligible", "selected", "filtered",
		"queued", "started", "cancelled", "timeout", "backoff", "identity_failed", "failed", "won",
		"reused", "denied", "unsupported", "success", "boot_connected", "boot_failed", "boot_sync_failed",
		"boot_sync", "resolve_input", "resolve_attempt", "resolve_failed", "resolve_connected",
		"input", "connect_returned", "connect_failed", "addr_conflict", "black_hole", "resource_limit",
		"path_started", "path_connected", "path_failed":
	default:
		result = "unknown"
	}
	kind := "dial"
	if strings.HasPrefix(result, "path_") {
		kind = "isolated_dial"
	}
	event := webui.PathEventEvidence{At: time.Now(), Kind: kind, Result: result, ConnRef: d.ref(c), Round: round}
	if len(addr) != 0 {
		event.Transport = addressLayer(addr)
		if len(addr.Bytes()) <= maxEvidenceAddrBytes {
			address := addr.String()
			if len(address) <= maxEvidenceAddrBytes {
				event.Addr = address
			}
		}
	}
	// The fork invokes this synchronously in the ordinary dial worker.
	// A diagnostic read or a burst may drop observations without pacing it.
	if round != 0 && !d.eventMu.TryLock() {
		return
	}
	if round == 0 {
		d.eventMu.Lock()
	}
	defer d.eventMu.Unlock()
	d.recordEvent(id, event)
}

func (d *connectionDiagnostics) addEvent(id peer.ID, event webui.PathEventEvidence) {
	d.eventMu.Lock()
	defer d.eventMu.Unlock()
	d.recordEvent(id, event)
}

// The caller holds d.eventMu.
func (d *connectionDiagnostics) recordEvent(id peer.ID, event webui.PathEventEvidence) {
	old := time.Now().Add(-pathEvidenceTTL)
	history := &d.events
	if event.Kind == "dial" || event.Kind == "isolated_dial" {
		history = &d.dialEvents
	}
	*history = slices.DeleteFunc(*history, func(e diagnosticEvent) bool {
		return e.event.At.Before(old)
	})
	first := -1
	count := 0
	for i, item := range *history {
		if item.peerID == id {
			if first < 0 {
				first = i
			}
			count++
		}
	}
	switch {
	case count >= maxPathEventsPerPeer:
		*history = slices.Delete(*history, first, first+1)
	case len(*history) >= maxPathEvents:
		*history = slices.Delete(*history, 0, 1)
	}
	*history = append(*history, diagnosticEvent{peerID: id, event: event})
}

func (d *connectionDiagnostics) relayBusy(id peer.ID) bool {
	if d == nil {
		return false
	}
	d.eventMu.Lock()
	defer d.eventMu.Unlock()
	for i := len(d.events) - 1; i >= 0; i-- {
		item := d.events[i]
		if item.peerID != id {
			continue
		}
		switch item.event.Kind {
		case holepunch.EndHolePunchEvtT, holepunch.ProtocolErrorEvtT:
			return false
		case holepunch.StartHolePunchEvtT, holepunch.HolePunchAttemptEvtT:
			return time.Since(item.event.At) < time.Minute
		}
	}
	return false
}
