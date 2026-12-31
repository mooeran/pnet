package service

// relay_tracker periodically resolves configured relay_peernames, makes a
// circuit-v2 reservation on each relay, and stores the resulting circuit
// multiaddrs so they are included in subsequent member-sync registry announces.
//
// Flow per relay peer:
//  1. Resolve peerName → (peerID, addrs) via center registry.
//  2. Call circuitv2client.Reserve – opens a /libp2p/circuit/relay/0.2.0/hop
//     stream to the relay and obtains a reservation.
//  3. Construct circuit multiaddrs:
//       <relay-transport-addr>/p2p/<relay-peerid>/p2p-circuit
//  4. Store addrs; they will be included in the next member-sync registry announce.

import (
	"context"
	"fmt"
	"sort"
	"time"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	circuitv2client "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"
	log "github.com/sirupsen/logrus"
)

const (
	relayRefreshInterval = 5 * time.Minute
	relayReserveTimeout  = 20 * time.Second
)

// relayTrackerLoop runs until ctx is cancelled.  It refreshes relay
// reservations immediately, then every relayRefreshInterval, or whenever
// relayRefreshCh is signalled (e.g. after a config merge).
func (r *nodeRuntime) relayTrackerLoop(ctx context.Context) {
	r.refreshRelayReservations(ctx)
	ticker := time.NewTicker(relayRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.relayRefreshCh:
			r.refreshRelayReservations(ctx)
		case <-ticker.C:
			r.refreshRelayReservations(ctx)
		}
	}
}

// refreshRelayReservations reads the current relay_peernames list and reserves
// a slot on each relay.
func (r *nodeRuntime) refreshRelayReservations(ctx context.Context) {
	r.policyMu.RLock()
	relayNames := append([]string(nil), r.mergedCfg.P2P.RelayPeerNames...)
	r.policyMu.RUnlock()

	var newAddrs []ma.Multiaddr
	for _, name := range relayNames {
		circuitAddrs, err := r.reserveOnRelay(ctx, name)
		if err != nil {
			log.WithError(err).WithField("relay_peername", name).Warn("pnet relay reservation failed")
			continue
		}
		newAddrs = append(newAddrs, circuitAddrs...)
	}

	r.relayMu.Lock()
	changed := !sameMultiaddrs(r.relayAddrs, newAddrs)
	r.relayAddrs = newAddrs
	r.relayMu.Unlock()

	// Trigger an immediate announce so peers learn about the new relay addrs.
	if changed {
		r.triggerSelfAnnounce(ctx)
		select {
		case r.bootRefreshCh <- bootRefreshAnnounceNow:
		default:
		}
	}
}

func sameMultiaddrs(left, right []ma.Multiaddr) bool {
	if len(left) != len(right) {
		return false
	}
	leftStrings := make([]string, 0, len(left))
	for _, addr := range left {
		leftStrings = append(leftStrings, addr.String())
	}
	rightStrings := make([]string, 0, len(right))
	for _, addr := range right {
		rightStrings = append(rightStrings, addr.String())
	}
	sort.Strings(leftStrings)
	sort.Strings(rightStrings)
	for index := range leftStrings {
		if leftStrings[index] != rightStrings[index] {
			return false
		}
	}
	return true
}

// reserveOnRelay resolves relayName from the center registry, calls
// circuitv2client.Reserve, and returns the constructed circuit multiaddrs.
func (r *nodeRuntime) reserveOnRelay(ctx context.Context, relayName string) ([]ma.Multiaddr, error) {
	rCtx, cancel := context.WithTimeout(ctx, relayReserveTimeout)
	defer cancel()

	resolved, err := r.resolvePeer(rCtx, relayName)
	if err != nil {
		return nil, fmt.Errorf("resolve relay %q: %w", relayName, err)
	}
	peerID, err := libp2ppeer.Decode(resolved.PeerID)
	if err != nil {
		return nil, fmt.Errorf("decode relay peerid: %w", err)
	}
	addrInfo, err := decodeAddrInfo(peerID, resolved.Addrs)
	if err != nil {
		return nil, fmt.Errorf("decode relay addrs: %w", err)
	}

	reservation, err := circuitv2client.Reserve(rCtx, r.host, *addrInfo)
	if err != nil {
		return nil, fmt.Errorf("circuit-v2 reserve on %q: %w", relayName, err)
	}

	log.WithFields(log.Fields{
		"relay_peername": relayName,
		"relay_peerid":   peerID,
		"expiry":         reservation.Expiration,
	}).Debug("pnet relay reservation renewed")

	// Construct circuit multiaddrs.
	// Use relay-reported vouched addresses when available (they may differ
	// from the registry addresses for NAT scenarios); fall back to the
	// addresses we resolved from the registry.
	var out []ma.Multiaddr
	if len(reservation.Addrs) > 0 {
		out, err = buildRelayCircuitAddrs(peerID, reservation.Addrs)
		if err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		out, err = buildRelayCircuitAddrs(peerID, addrInfo.Addrs)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// buildRelayCircuitAddrs converts relay base multiaddrs (with or without a
// trailing /p2p/<relayID> component, such as circuit-v2 reservation.Addrs) into
// deduplicated <relay-transport>/p2p/<relayID>/p2p-circuit addresses.
func buildRelayCircuitAddrs(relayID libp2ppeer.ID, baseAddrs []ma.Multiaddr) ([]ma.Multiaddr, error) {
	if relayID == "" {
		return nil, fmt.Errorf("relay peerid is empty")
	}
	circuitSuffix, err := ma.NewMultiaddr(fmt.Sprintf("/p2p/%s/p2p-circuit", relayID))
	if err != nil {
		return nil, fmt.Errorf("build circuit suffix: %w", err)
	}
	seen := make(map[string]struct{}, len(baseAddrs))
	out := make([]ma.Multiaddr, 0, len(baseAddrs))
	for _, addr := range baseAddrs {
		if addr == nil {
			continue
		}
		if _, err := addr.ValueForProtocol(ma.P_CIRCUIT); err == nil {
			continue
		}
		transport := addr
		mismatch := false
		for transport != nil {
			next, id := libp2ppeer.SplitAddr(transport)
			if id == "" {
				break
			}
			if id != relayID {
				mismatch = true
				break
			}
			transport = next
		}
		if mismatch || transport == nil {
			continue
		}
		circuitAddr := transport.Encapsulate(circuitSuffix)
		key := circuitAddr.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, circuitAddr)
	}
	return out, nil
}
