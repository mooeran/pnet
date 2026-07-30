//go:build !linux

package vpn

import (
	"context"
	"net"
)

func MarkedDialContext(uint32) func(ctx context.Context, network, address string) (net.Conn, error) {
	return nil
}
