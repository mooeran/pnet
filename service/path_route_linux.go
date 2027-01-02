//go:build linux

package service

import (
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"pnet/config"
	"pnet/vpn"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var virtualRouteDevice = regexp.MustCompile(`^(tun|tap|utun|wg|ppp|ipsec)[0-9]+`)

func pathRouteSafe(cfg config.VpnConfig, ip netip.Addr) bool {
	if !cfg.Enabled {
		return true
	}
	iface := strings.TrimSpace(cfg.Interface)
	if iface == "" {
		iface = "pnet0"
		if strings.EqualFold(cfg.Role, "gateway") {
			iface = "pnet-vpn"
		}
	}
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return false
	}
	defer handle.Close()
	if handle.SetSocketTimeout(125*time.Millisecond) != nil {
		return false
	}
	routeOK := func(mark uint32) bool {
		routes, err := handle.RouteGetWithOptions(net.IP(ip.AsSlice()), &netlink.RouteGetOptions{Mark: mark})
		if err != nil || len(routes) == 0 {
			return false
		}
		for _, route := range routes {
			if route.Type != unix.RTN_UNICAST || route.LinkIndex == 0 || len(route.MultiPath) != 0 {
				return false
			}
			link, err := handle.LinkByIndex(route.LinkIndex)
			if err != nil || link.Attrs().Name == iface || link.Type() == "tuntap" ||
				link.Type() == "tun" || virtualRouteDevice.MatchString(link.Attrs().Name) {
				return false
			}
		}
		return true
	}
	// The first route lookup happens before the UDP OUTPUT mark. Validate
	// both routes so probe traffic cannot depend on marking rescuing a TUN route.
	if !routeOK(0) {
		return false
	}
	return !cfg.PolicyRoutingEnabled() || !cfg.IptablesP2pMarkEnabled() ||
		!ip.Is4() || routeOK(vpn.DefaultFwMark(cfg.P2pFwMark))
}
