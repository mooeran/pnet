//go:build linux

package netdefgw

import (
	"fmt"
	"net"
	"syscall"

	"github.com/vishvananda/netlink"
)

func DefaultIPv4Gateway() (net.IP, error) {
	routes, err := netlink.RouteList(nil, syscall.AF_INET)
	if err != nil {
		return nil, err
	}
	for _, r := range routes {
		if r.Dst == nil || r.Dst.String() == "0.0.0.0/0" {
			if r.Gw != nil {
				ip := r.Gw.To4()
				if ip == nil {
					return nil, fmt.Errorf("default gateway is not IPv4")
				}
				return ip, nil
			}
		}
	}
	return nil, fmt.Errorf("no default IPv4 route found")
}
