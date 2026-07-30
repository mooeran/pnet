//go:build linux

package service

import (
	"context"
	"net"

	"pnet/config"
	"pnet/vpn"

	libp2p "github.com/libp2p/go-libp2p"
	libp2ptcp "github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ma "github.com/multiformats/go-multiaddr"
)

func tcpTransportOptions(cfg *config.Config) []libp2p.Option {
	if cfg == nil || !cfg.Vpn.Enabled || !cfg.Vpn.PolicyRoutingEnabled() {
		return []libp2p.Option{libp2p.Transport(libp2ptcp.NewTCPTransport)}
	}
	mark := vpn.DefaultFwMark(cfg.Vpn.P2pFwMark)
	dial := vpn.MarkedDialContext(mark)
	custom := func(_ ma.Multiaddr) (libp2ptcp.ContextDialer, error) {
		return markedDialer{dial: dial}, nil
	}
	return []libp2p.Option{
		libp2p.Transport(libp2ptcp.NewTCPTransport, libp2ptcp.WithDialerForAddr(custom)),
	}
}

type markedDialer struct {
	dial func(ctx context.Context, network, address string) (net.Conn, error)
}

func (m markedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return m.dial(ctx, network, address)
}
