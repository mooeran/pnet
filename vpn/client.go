package vpn

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"pnet/config"
	"pnet/internal/p2pstream"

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
	routeMu          sync.Mutex
	closed           bool
	cancel           context.CancelFunc
	teardownNetwork  func()
	syncExcludeHosts func([]net.IP) error
	cfg              config.VpnConfig
	p2p              config.P2PConfig
	hostAddrs        []string
	gatewayAddrs     []string
	registryAddrs    RegistryAddrsProvider
}

func (s *clientSession) Close() {
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.cancel != nil {
		s.cancel()
	}
	s.teardownNetwork()
}

func (s *clientSession) refreshP2PExcludes() {
	if s == nil || !s.cfg.AutoExcludeP2PEnabled() {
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
	// Registry collection can overlap closing. Only mutate routes while the
	// session still owns them.
	s.routeMu.Lock()
	if s.closed {
		s.routeMu.Unlock()
		return
	}
	err := s.syncExcludeHosts(hosts)
	s.routeMu.Unlock()
	if err != nil {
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

	stream, streamReader, err := openClientStream(resolveCtx, host,
		libp2ppeer.AddrInfo{ID: peerID, Addrs: maddrs}, cfg.GatewayPeerName, cfg.Address)
	if err != nil {
		dev.Close()
		if policy != nil {
			policy.Teardown()
		}
		return nil, err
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

	sess := &clientSession{
		teardownNetwork: func() {
			teardownTUNRouting(rs)
			if policy != nil {
				policy.Teardown()
			}
			_ = dev.Close()
		},
		syncExcludeHosts: rs.syncExcludeHosts,
		cfg:              cfg,
		p2p:              p2p,
		hostAddrs:        append([]string(nil), hostAddrs...),
		gatewayAddrs:     gatewayAddrStrs,
		registryAddrs:    registry,
	}
	sess.startForwarding(ctx, dev, stream, streamReader, p2pstream.Established(host, stream))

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

type clientPacketDevice interface {
	ReadPacket() ([]byte, error)
	WritePacket([]byte) error
}

func (s *clientSession) startForwarding(parent context.Context, dev clientPacketDevice, stream io.ReadWriteCloser, reader io.Reader, done func()) {
	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel
	// Keep the interface and routes in place after stream loss so a full
	// tunnel continues to fail closed until explicit service shutdown.
	context.AfterFunc(ctx, func() {
		_ = stream.Close()
		done()
	})
	go func() {
		defer cancel()
		runClientTUNLoop(ctx, dev, stream)
	}()
	go func() {
		defer cancel()
		runClientStreamLoop(ctx, dev, reader)
	}()
}

// openClientStream completes exactly one VPN handshake on the selected stream.
func openClientStream(ctx context.Context, host libp2phost.Host, target libp2ppeer.AddrInfo, gateway, address string) (network.Stream, *bufio.Reader, error) {
	stream, err := p2pstream.Open(network.WithAllowLimitedConn(ctx, "vpn"), host, target, gateway, ProtocolID)
	if err != nil {
		return nil, nil, fmt.Errorf("open vpn stream: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.Reset() })
	ok := false
	defer func() {
		stop()
		if !ok {
			_ = stream.Reset()
		}
	}()
	if err := writeJSONLine(stream, ConnectRequest{ClientAddr: address}); err != nil {
		return nil, nil, err
	}
	reader := bufio.NewReader(stream)
	var resp ConnectResponse
	if err := readJSONLine(reader, &resp); err != nil {
		return nil, nil, err
	}
	if !resp.OK {
		return nil, nil, fmt.Errorf("vpn gateway refused: %s", resp.Error)
	}
	if !stop() {
		return nil, nil, ctx.Err()
	}
	_ = stream.SetDeadline(time.Time{})
	ok = true
	return stream, reader, nil
}

func runClientTUNLoop(ctx context.Context, dev clientPacketDevice, stream io.Writer) {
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

func runClientStreamLoop(ctx context.Context, dev clientPacketDevice, r io.Reader) {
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
