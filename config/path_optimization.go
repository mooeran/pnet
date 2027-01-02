package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

const (
	PathOff     = "off"
	PathObserve = "observe"
	PathAuto    = "auto"
)

// PathOptimization authorizes active operations and reception independently.
// Only the node's local config can set these fields.
type PathOptimization struct {
	Enabled bool                      `yaml:"enabled,omitempty"`
	Accept  bool                      `yaml:"accept,omitempty"`
	Mode    string                    `yaml:"mode,omitempty"`
	Peers   map[string]PathPeerPolicy `yaml:"peers,omitempty"`
}

type PathPeerPolicy struct {
	AllowPrivate bool     `yaml:"allow_private,omitempty"`
	AllowAddrs   []string `yaml:"allow_addrs,omitempty"`
}

func (c P2PConfig) ConnectionDiagnosticsEnabled() bool {
	return c.ConnectionDiagnostics == nil || *c.ConnectionDiagnostics
}

func (c PathOptimization) EffectiveMode() string {
	if c.Mode == "" {
		return PathOff
	}
	return c.Mode
}

func (c PathOptimization) Validate() error {
	if !slices.Contains([]string{PathOff, PathObserve, PathAuto}, c.EffectiveMode()) {
		return fmt.Errorf("p2p.path_optimization.mode must be off, observe or auto")
	}
	if len(c.Peers) > 512 {
		return fmt.Errorf("p2p.path_optimization.peers exceeds 512 entries")
	}
	for rawID, policy := range c.Peers {
		id, err := peer.Decode(rawID)
		if err != nil || id.String() != rawID {
			return fmt.Errorf("p2p.path_optimization.peers requires canonical PeerID keys")
		}
		if len(policy.AllowAddrs) > 32 {
			return fmt.Errorf("p2p.path_optimization.peers[%s].allow_addrs exceeds 32 entries", id)
		}
		for i, raw := range policy.AllowAddrs {
			addr, err := ma.NewMultiaddr(raw)
			if err == nil {
				_, _, err = PathEndpoint(addr)
			}
			if err != nil {
				return fmt.Errorf("p2p.path_optimization.peers[%s].allow_addrs[%d]: %w", id, i, err)
			}
		}
	}
	return nil
}

// PathEndpoint validates a direct, DNS-free QUIC endpoint without a peer suffix.
func PathEndpoint(addr ma.Multiaddr) (netip.AddrPort, ma.Multiaddr, error) {
	if len(addr) != 3 || (addr[0].Code() != ma.P_IP4 && addr[0].Code() != ma.P_IP6) ||
		addr[1].Code() != ma.P_UDP || addr[2].Code() != ma.P_QUIC_V1 {
		return netip.AddrPort{}, nil, fmt.Errorf("expected /ip4 or /ip6, /udp and /quic-v1")
	}
	ip, err := netip.ParseAddr(addr[0].Value())
	if err != nil {
		return netip.AddrPort{}, nil, err
	}
	port, err := strconv.ParseUint(addr[1].Value(), 10, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, nil, fmt.Errorf("expected a nonzero UDP port")
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
		addr, err = ma.NewMultiaddr(fmt.Sprintf("/ip4/%s/udp/%d/quic-v1", ip, port))
		if err != nil {
			return netip.AddrPort{}, nil, err
		}
	}
	return netip.AddrPortFrom(ip, uint16(port)), addr, nil
}
