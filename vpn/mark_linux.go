//go:build linux

package vpn

import (
	"context"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// MarkedNetDialer returns a dialer that sets SO_MARK on TCP sockets for policy routing.
func MarkedNetDialer(mark uint32) *net.Dialer {
	if mark == 0 {
		mark = DefaultP2PFwMark
	}
	return &net.Dialer{
		Timeout: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			var markErr error
			err := c.Control(func(fd uintptr) {
				markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			})
			if err != nil {
				return err
			}
			return markErr
		},
	}
}

// MarkedDialContext matches libp2p tcp.ContextDialer.
func MarkedDialContext(mark uint32) func(ctx context.Context, network, address string) (net.Conn, error) {
	d := MarkedNetDialer(mark)
	return d.DialContext
}
