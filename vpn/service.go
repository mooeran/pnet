package vpn

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"pnet/config"
	"pnet/pki"

	libp2phost "github.com/libp2p/go-libp2p/core/host"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// Service owns VPN client or gateway lifecycle.
type Service struct {
	mu      sync.Mutex
	client  *clientSession
	gateway *gatewayHub
	role    string
}

// Start creates VPN according to cfg. Only one role per process instance.
func Start(ctx context.Context, host libp2phost.Host, cfg config.VpnConfig, p2p config.P2PConfig, hostAddrs []string, resolver PeerResolver, registry RegistryAddrsProvider, peerIdentity func(libp2ppeer.ID) (pki.Identity, bool), authorizer func(pki.Identity) error) (*Service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	role := strings.ToLower(strings.TrimSpace(cfg.Role))
	svc := &Service{role: role}
	switch role {
	case "client":
		c, err := startClient(ctx, host, cfg, p2p, hostAddrs, resolver, registry)
		if err != nil {
			return nil, err
		}
		svc.client = c
	case "gateway":
		h, err := startGateway(ctx, host, cfg, peerIdentity, authorizer)
		if err != nil {
			return nil, err
		}
		svc.gateway = h
	default:
		return nil, fmt.Errorf("vpn.role must be client or gateway, got %q", cfg.Role)
	}
	return svc, nil
}

// EnforceAuthorizer re-evaluates all active VPN gateway sessions against the
// current authorizer and resets any session that is no longer permitted.
func (s *Service) EnforceAuthorizer() {
	if s == nil {
		return
	}
	s.mu.Lock()
	gw := s.gateway
	s.mu.Unlock()
	if gw != nil {
		gw.enforceAuthorizer()
	}
}

// RefreshRegistryExcludes updates P2P exclude host routes from the latest registry snapshot.
func (s *Service) RefreshRegistryExcludes() {
	if s == nil {
		return
	}
	s.mu.Lock()
	c := s.client
	s.mu.Unlock()
	if c == nil || !c.cfg.RegistryExcludeRefreshEnabled() {
		return
	}
	c.refreshP2PExcludes()
}

// Close stops VPN and removes routes.
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		s.client.Close()
		s.client = nil
	}
	if s.gateway != nil {
		s.gateway.closed.Store(true)
		if s.gateway.stop != nil {
			s.gateway.stop()
		}
		if s.gateway.tun != nil {
			s.gateway.tun.Close()
		}
		s.gateway = nil
	}
}

// RuntimeResolver adapts node-style resolve into PeerResolver.
type RuntimeResolver struct {
	Resolve func(ctx context.Context, peerName string) (peerID libp2ppeer.ID, addrs []ma.Multiaddr, err error)
}

func (r RuntimeResolver) ResolvePeer(ctx context.Context, peerName string) (libp2ppeer.ID, []ma.Multiaddr, error) {
	if r.Resolve == nil {
		return "", nil, fmt.Errorf("vpn resolver not configured")
	}
	return r.Resolve(ctx, peerName)
}

// RuntimeRegistry exposes member-registry addresses to the VPN client.
type RuntimeRegistry struct {
	Addrs func() []string
}

func (r RuntimeRegistry) RegistryPeerAddrs() []string {
	if r.Addrs == nil {
		return nil
	}
	return r.Addrs()
}
