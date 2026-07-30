package vpn

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"io"

	"pnet/config"

	libp2phost "github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	log "github.com/sirupsen/logrus"
)

// PeerResolver resolves a peername to dial information.
type PeerResolver interface {
	ResolvePeer(ctx context.Context, peerName string) (peerID libp2ppeer.ID, addrs []ma.Multiaddr, err error)
}

// RegistryAddrsProvider returns multiaddr strings for all known peers (member registry).
type RegistryAddrsProvider interface {
	RegistryPeerAddrs() []string
}

type clientSession struct {
	tun           *tunDevice
	routes        *routeSetup
	policy        *PolicyState
	cancel        context.CancelFunc
	cfg           config.VpnConfig
	p2p           config.P2PConfig
	hostAddrs     []string
	gatewayAddrs  []string
	registryAddrs RegistryAddrsProvider
}

func (s *clientSession) Close() {
	if s.cancel != nil {
		s.cancel()
	}
	teardownTUNRouting(s.routes)
	if s.policy != nil {
		s.policy.Teardown()
	}
	if s.tun != nil {
		s.tun.Close()
	}
}

func (s *clientSession) refreshP2PExcludes() {
	if s == nil || s.routes == nil || !s.cfg.AutoExcludeP2PEnabled() {
		return
	}
	var registry []string
	if s.registryAddrs != nil {
		registry = s.registryAddrs.RegistryPeerAddrs()
	}
	hosts := FilterExcludeConflicts(CollectP2PExcludeIPs(
		s.p2p.BootAddrs,
		s.p2p.ListenAddrs,
		s.p2p.ExternalAddrs,
		s.hostAddrs,
		append(append([]string{}, s.gatewayAddrs...), registry...),
		s.cfg.ExcludeRoutes,
	), effectiveClientRoutes(s.cfg))
	if err := s.routes.syncExcludeHosts(hosts); err != nil {
		log.WithError(err).Warn("vpn refresh p2p exclude routes failed")
		return
	}
	log.WithField("exclude_count", len(hosts)).Debug("vpn refreshed p2p exclude routes")
}

func effectiveClientRoutes(cfg config.VpnConfig) []string {
	if !cfg.AllowDefaultRoute {
		return cfg.Routes
	}
	routes := append([]string{}, cfg.Routes...)
	if !ContainsDefaultRoute(routes) {
		routes = append(routes, "0.0.0.0/0")
	}
	return routes
}

func startClient(ctx context.Context, host libp2phost.Host, cfg config.VpnConfig, p2p config.P2PConfig, hostAddrs []string, resolver PeerResolver, registry RegistryAddrsProvider) (*clientSession, error) {
	if strings.TrimSpace(cfg.GatewayPeerName) == "" {
		return nil, fmt.Errorf("vpn.gateway_peername is required for client role")
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = 1420
	}
	iface := cfg.Interface
	if iface == "" {
		iface = "pnet0"
	}

	var policy *PolicyState
	tunNameForPolicy := normalizeTUNName(iface)
	if cfg.PolicyRoutingEnabled() {
		mark := DefaultFwMark(cfg.P2pFwMark)
		table := DefaultRoutingTable(cfg.RoutingTable)
		ps, err := SetupP2PPolicyRouting(mark, table, tunNameForPolicy, cfg.IptablesP2pMarkEnabled())
		if err != nil {
			return nil, fmt.Errorf("vpn policy routing: %w", err)
		}
		policy = ps
		log.WithFields(log.Fields{"fwmark": mark, "table": table}).Info("vpn p2p policy routing enabled")
	}

	dev, err := openTUN(iface, mtu)
	if err != nil {
		if policy != nil {
			policy.Teardown()
		}
		return nil, err
	}
	tunName, _ := dev.Name()

	resolveCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	peerID, maddrs, err := resolver.ResolvePeer(resolveCtx, cfg.GatewayPeerName)
	if err != nil {
		dev.Close()
		if policy != nil {
			policy.Teardown()
		}
		return nil, fmt.Errorf("resolve gateway %s: %w", cfg.GatewayPeerName, err)
	}
	gatewayAddrStrs := make([]string, 0, len(maddrs))
	for _, a := range maddrs {
		gatewayAddrStrs = append(gatewayAddrStrs, a.String())
	}

	var excludeHosts []net.IP
	if cfg.AutoExcludeP2PEnabled() {
		var regAddrs []string
		if registry != nil {
			regAddrs = registry.RegistryPeerAddrs()
		}
		excludeHosts = FilterExcludeConflicts(CollectP2PExcludeIPs(
			p2p.BootAddrs,
			p2p.ListenAddrs,
			p2p.ExternalAddrs,
			hostAddrs,
			append(append([]string{}, gatewayAddrStrs...), regAddrs...),
			cfg.ExcludeRoutes,
		), effectiveClientRoutes(cfg))
		log.WithField("exclude_count", len(excludeHosts)).Info("vpn installed p2p exclude host routes")
	}

	dialCtx := network.WithAllowLimitedConn(ctx, "vpn")
	if err := host.Connect(dialCtx, libp2ppeer.AddrInfo{ID: peerID, Addrs: maddrs}); err != nil {
		dev.Close()
		if policy != nil {
			policy.Teardown()
		}
		return nil, fmt.Errorf("connect gateway: %w", err)
	}
	stream, err := host.NewStream(dialCtx, peerID, ProtocolID)
	if err != nil {
		dev.Close()
		if policy != nil {
			policy.Teardown()
		}
		return nil, fmt.Errorf("open vpn stream: %w", err)
	}

	streamReader := bufio.NewReader(stream)
	req := ConnectRequest{ClientAddr: cfg.Address}
	if err := writeJSONLine(stream, req); err != nil {
		stream.Close()
		dev.Close()
		if policy != nil {
			policy.Teardown()
		}
		return nil, err
	}
	var resp ConnectResponse
	if err := readJSONLine(streamReader, &resp); err != nil {
		stream.Close()
		dev.Close()
		if policy != nil {
			policy.Teardown()
		}
		return nil, err
	}
	if !resp.OK {
		stream.Close()
		dev.Close()
		if policy != nil {
			policy.Teardown()
		}
		return nil, fmt.Errorf("vpn gateway refused: %s", resp.Error)
	}

	rs, err := setupTUNRouting(tunName, cfg.Address, effectiveClientRoutes(cfg), cfg.ExcludeRoutes, excludeHosts)
	if err != nil {
		stream.Close()
		dev.Close()
		if policy != nil {
			policy.Teardown()
		}
		return nil, err
	}

	sessCtx, sessCancel := context.WithCancel(ctx)
	sess := &clientSession{
		tun:           dev,
		routes:        rs,
		policy:        policy,
		cancel:        sessCancel,
		cfg:           cfg,
		p2p:           p2p,
		hostAddrs:     append([]string(nil), hostAddrs...),
		gatewayAddrs:  gatewayAddrStrs,
		registryAddrs: registry,
	}

	go runClientTUNLoop(sessCtx, dev, stream)
	go runClientStreamLoop(sessCtx, dev, streamReader)

	log.WithField("interface", tunName).Info("vpn client started")
	log.WithFields(log.Fields{
		"interface":        tunName,
		"gateway":          cfg.GatewayPeerName,
		"routes":           effectiveClientRoutes(cfg),
		"policy_routing":   cfg.PolicyRoutingEnabled(),
		"registry_refresh": cfg.RegistryExcludeRefreshEnabled(),
	}).Debug("vpn client topology configured")
	return sess, nil
}

func runClientTUNLoop(ctx context.Context, dev *tunDevice, stream network.Stream) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		pkt, err := dev.ReadPacket()
		if err != nil {
			return
		}
		if err := writeFrame(stream, pkt); err != nil {
			return
		}
	}
}

func runClientStreamLoop(ctx context.Context, dev *tunDevice, r io.Reader) {
	buf := make([]byte, maxFrameSize)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		pkt, err := readFrame(r, buf)
		if err != nil {
			return
		}
		if err := dev.WritePacket(pkt); err != nil {
			return
		}
	}
}
