package service

import (
	"context"
	"fmt"
	"sync/atomic"

	"pnet/config"
	"pnet/pki"
	"pnet/vpn"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

type vpnService struct {
	svc atomic.Pointer[vpn.Service]
}

func startVpn(ctx context.Context, cfg config.VpnConfig, p2p config.P2PConfig, runtime *nodeRuntime) (*vpnService, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if runtime == nil || runtime.host == nil {
		return nil, fmt.Errorf("vpn requires node runtime")
	}
	hostAddrs := make([]string, 0, len(runtime.host.Addrs()))
	for _, a := range runtime.host.Addrs() {
		hostAddrs = append(hostAddrs, a.String())
	}
	resolver := vpn.RuntimeResolver{
		Resolve: func(ctx context.Context, peerName string) (libp2ppeer.ID, []ma.Multiaddr, error) {
			resp, err := runtime.resolvePeer(ctx, peerName)
			if err != nil {
				return "", nil, err
			}
			peerID, err := libp2ppeer.Decode(resp.PeerID)
			if err != nil {
				return "", nil, err
			}
			info, err := decodeAddrInfo(peerID, resp.Addrs)
			if err != nil {
				return "", nil, err
			}
			return info.ID, info.Addrs, nil
		},
	}
	registry := vpn.RuntimeRegistry{
		Addrs: func() []string {
			if runtime.registry == nil {
				return nil
			}
			return runtime.registry.allAddrs()
		},
	}
	svc, err := vpn.Start(ctx, runtime.streamHost, cfg, p2p, hostAddrs, resolver, registry, func(id libp2ppeer.ID) (pki.Identity, bool) {
		return runtime.verifiedPeers.VerifiedIdentity(id)
	}, runtime.authorizeInboundVPN)
	if err != nil {
		return nil, err
	}
	vs := &vpnService{}
	vs.svc.Store(svc)
	return vs, nil
}

func (s *vpnService) refreshRegistryExcludes() {
	if s == nil {
		return
	}
	if svc := s.svc.Load(); svc != nil {
		svc.RefreshRegistryExcludes()
	}
}

func (s *vpnService) enforceAuthorizer() {
	if s == nil {
		return
	}
	if svc := s.svc.Load(); svc != nil {
		svc.EnforceAuthorizer()
	}
}

func (s *vpnService) close() {
	if s == nil {
		return
	}
	if svc := s.svc.Swap(nil); svc != nil {
		svc.Close()
	}
}
