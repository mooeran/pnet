//go:build !linux

package service

import (
	libp2p "github.com/libp2p/go-libp2p"
	libp2ptcp "github.com/libp2p/go-libp2p/p2p/transport/tcp"
	"pnet/config"
)

func tcpTransportOptions(cfg *config.Config) []libp2p.Option {
	_ = cfg
	return []libp2p.Option{libp2p.Transport(libp2ptcp.NewTCPTransport)}
}
