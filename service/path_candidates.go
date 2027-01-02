package service

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"pnet/config"
	"pnet/pki"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

type pathCandidate struct {
	addr   ma.Multiaddr
	socket netip.AddrPort
	source string
}

type pathCandidates struct {
	values         []pathCandidate
	key            [32]byte
	routeRejected  bool
	advertisedCert [32]byte
}

func (c pathCandidates) emptyReason() string {
	if c.routeRejected {
		return "unsafe_route"
	}
	return "no_candidate"
}

var specialPathPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("2620:4f:8000::/48"),
}

var globalPathIPv6 = netip.MustParsePrefix("2000::/3")

func allowedPathIP(ip netip.Addr, allowPrivate bool) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.IsPrivate() {
		return allowPrivate
	}
	if ip.Is6() && !globalPathIPv6.Contains(ip) {
		return false
	}
	return !slices.ContainsFunc(specialPathPrefixes, func(prefix netip.Prefix) bool {
		return prefix.Contains(ip)
	})
}

// withCandidates holds the signed-record read lock through the final validation
// callback. Publication and selection therefore see a consistent registry record.
func (m *pathManager) withCandidates(id peer.ID, name string, now time.Time, fn func(pathCandidates) error) error {
	gm := m.runtime.memberSyncMgr
	if gm != nil {
		gm.regMu.RLock()
		defer gm.regMu.RUnlock()
	}
	record, found := m.runtime.registry.get(name)
	if found && record.PeerID != id.String() {
		return pathFailure("stale")
	}
	var signedAddrs []string
	var advertisedCert [32]byte
	if found && gm != nil {
		signed, ok := gm.regCache[name]
		if ok && (signed.Record.PeerID != id.String() || !equalStringSlices(signed.Record.Addrs, record.Addrs)) {
			return pathFailure("stale")
		}
		if ok && signed.Record.PeerName == name && signed.Record.PeerID == id.String() &&
			record.PeerName == name &&
			registryTimestampAcceptable(signed.Record.Timestamp, now) &&
			!time.Unix(signed.Record.Timestamp, 0).Before(now.Add(-registryRecordTTL)) &&
			gm.verifyRegistryRecord(&signed) == nil {
			if cert, err := gm.parseTrustedCert(signed.CertPEM); err == nil {
				if pk, err := pki.Libp2pPublicKey(cert.PublicKey); err == nil {
					if signer, err := peer.IDFromPublicKey(pk); err == nil && signer == id {
						signedAddrs = signed.Record.Addrs
					}
				}
			}
		}
		if ok {
			advertisedCert = sha256.Sum256(signed.CertPEM)
		}
	}

	policy := m.settings.Peers[id.String()]
	allowed := make(map[netip.AddrPort]struct{}, len(policy.AllowAddrs))
	for _, raw := range policy.AllowAddrs {
		addr, err := ma.NewMultiaddr(raw)
		if err != nil {
			continue
		}
		if socket, _, err := config.PathEndpoint(addr); err == nil {
			allowed[socket] = struct{}{}
		}
	}
	own, err := m.ownPathAddresses()
	if err != nil {
		return pathFailure("unsafe_route")
	}
	vpnConfig := m.runtime.currentMergedConfig().Vpn
	var values []pathCandidate
	seen := make(map[netip.AddrPort]struct{})
	routeRejected := false
	add := func(raws []string, source string) {
		for _, raw := range raws {
			parsed, err := peer.AddrInfoFromString(strings.TrimSpace(raw))
			if err != nil || parsed.ID != id || len(parsed.Addrs) != 1 {
				continue
			}
			socket, addr, err := config.PathEndpoint(parsed.Addrs[0])
			if err != nil || !m.ipAllowed(socket.Addr(), policy.AllowPrivate) {
				continue
			}
			if _, self := own[socket.Addr().Unmap()]; self {
				continue
			}
			if _, ok := allowed[socket]; len(policy.AllowAddrs) > 0 && !ok {
				continue
			}
			if _, ok := seen[socket]; ok {
				continue
			}
			seen[socket] = struct{}{}
			candidate := pathCandidate{addr: addr, socket: socket, source: source}
			if !m.routeSafe(vpnConfig, candidate.socket.Addr()) {
				routeRejected = true
				continue
			}
			values = append(values, candidate)
		}
	}
	add(signedAddrs, "registry")
	add(m.runtime.cfg.P2P.BootAddrs, "boot")
	slices.SortFunc(values, func(a, b pathCandidate) int {
		return a.socket.Compare(b.socket)
	})
	keys := make([]string, len(values))
	for i, value := range values {
		keys[i] = value.socket.String()
	}
	return fn(pathCandidates{values: values, key: hashStrings(keys),
		routeRejected: routeRejected, advertisedCert: advertisedCert})
}

func (m *pathManager) ownPathAddresses() (map[netip.Addr]struct{}, error) {
	out := make(map[netip.Addr]struct{})
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, addr := range interfaces {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
			out[prefix.Addr().Unmap()] = struct{}{}
		}
	}
	host := m.runtime.host
	add := func(addr ma.Multiaddr) {
		if len(addr) == 0 || (addr[0].Code() != ma.P_IP4 && addr[0].Code() != ma.P_IP6) {
			return
		}
		if ip, err := netip.ParseAddr(addr[0].Value()); err == nil {
			out[ip.Unmap()] = struct{}{}
		}
	}
	for _, addr := range host.Network().ListenAddresses() {
		add(addr)
	}
	for _, addr := range host.Addrs() {
		add(addr)
	}
	for _, raw := range m.runtime.currentMergedConfig().P2P.ExternalAddrs {
		if addr, err := ma.NewMultiaddr(raw); err == nil {
			add(addr)
		}
	}
	return out, nil
}

func (m *pathManager) checkPathRoute(candidate pathCandidate) error {
	cfg := m.runtime.currentMergedConfig()
	if cfg == nil || !m.routeSafe(cfg.Vpn, candidate.socket.Addr()) {
		return pathFailure("unsafe_route")
	}
	return nil
}

func (m *pathManager) checkPathDestination(candidate pathCandidate, remote net.Addr) error {
	udp, ok := remote.(*net.UDPAddr)
	if !ok || udp.AddrPort().Addr().Zone() != "" ||
		netip.AddrPortFrom(udp.AddrPort().Addr().Unmap(), udp.AddrPort().Port()) != candidate.socket {
		return fmt.Errorf("%w: QUIC socket destination changed", pathFailure("identity_failed"))
	}
	return nil
}
