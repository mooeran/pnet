//go:build linux

package vpn

import (
	"fmt"
	"net"
	"sync"
	"syscall"

	"github.com/vishvananda/netlink"
)

type routeSetup struct {
	mu           sync.Mutex
	tunName      string
	vpnRoutes    []*net.IPNet
	excludeHosts map[string]net.IP
	installed    []netlink.Route
	defaultGW    net.IP
	defaultDev   int
}

func setupTUNRouting(tunName, address string, routes, excludeCIDRs []string, excludeHosts []net.IP) (*routeSetup, error) {
	link, err := netlink.LinkByName(tunName)
	if err != nil {
		return nil, fmt.Errorf("link %s: %w", tunName, err)
	}
	addr, err := netlink.ParseAddr(address)
	if err != nil {
		return nil, fmt.Errorf("parse address %s: %w", address, err)
	}
	if err := netlink.AddrAdd(link, addr); err != nil && !addrExists(err) {
		return nil, fmt.Errorf("addr add %s: %w", address, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return nil, fmt.Errorf("link up %s: %w", tunName, err)
	}

	vpnRoutes, err := ParseRoutePrefixes(routes)
	if err != nil {
		return nil, err
	}
	excludeNets, err := ParseRoutePrefixes(excludeCIDRs)
	if err != nil {
		return nil, err
	}

	defaultGW, defaultDev, gwErr := defaultRoute()
	if gwErr != nil {
		return nil, fmt.Errorf("default route for p2p exclude: %w", gwErr)
	}

	rs := &routeSetup{
		tunName:      tunName,
		vpnRoutes:    vpnRoutes,
		excludeHosts: make(map[string]net.IP),
		defaultGW:    defaultGW,
		defaultDev:   defaultDev,
	}

	for _, ip := range excludeHosts {
		if err := rs.addExcludeHostLocked(ip); err != nil {
			rs.rollback()
			return nil, err
		}
	}
	for _, n := range excludeNets {
		if r := routeViaNet(n, defaultGW, defaultDev); r != nil {
			if err := netlink.RouteAdd(r); err != nil && !routeExists(err) {
				rs.rollback()
				return nil, fmt.Errorf("exclude route %s: %w", n, err)
			}
			rs.installed = append(rs.installed, *r)
		}
	}

	for _, n := range vpnRoutes {
		r := &netlink.Route{
			Dst:       n,
			LinkIndex: link.Attrs().Index,
			Scope:     netlink.SCOPE_UNIVERSE,
		}
		if err := netlink.RouteAdd(r); err != nil && !routeExists(err) {
			rs.rollback()
			return nil, fmt.Errorf("vpn route %s: %w", n, err)
		}
		rs.installed = append(rs.installed, *r)
	}
	return rs, nil
}

func (rs *routeSetup) syncExcludeHosts(hosts []net.IP) error {
	if rs == nil {
		return nil
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	want := make(map[string]net.IP, len(hosts))
	for _, ip := range hosts {
		if ip == nil {
			continue
		}
		want[ip.String()] = ip
	}
	for key, ip := range want {
		if _, ok := rs.excludeHosts[key]; ok {
			continue
		}
		if err := rs.addExcludeHostLocked(ip); err != nil {
			return err
		}
	}
	for key, ip := range rs.excludeHosts {
		if _, keep := want[key]; keep {
			continue
		}
		if err := rs.delExcludeHostLocked(ip); err != nil {
			return err
		}
	}
	return nil
}

func (rs *routeSetup) addExcludeHostLocked(ip net.IP) error {
	if r := hostRouteVia(ip, rs.defaultGW, rs.defaultDev); r != nil {
		if err := netlink.RouteAdd(r); err != nil && !routeExists(err) {
			return fmt.Errorf("exclude host route %s: %w", ip, err)
		}
		rs.installed = append(rs.installed, *r)
	}
	rs.excludeHosts[ip.String()] = ip
	return nil
}

func (rs *routeSetup) delExcludeHostLocked(ip net.IP) error {
	r := hostRouteVia(ip, rs.defaultGW, rs.defaultDev)
	if r != nil {
		_ = netlink.RouteDel(r)
	}
	delete(rs.excludeHosts, ip.String())
	rs.installed = pruneInstalled(rs.installed, r)
	return nil
}

func pruneInstalled(installed []netlink.Route, target *netlink.Route) []netlink.Route {
	if target == nil || target.Dst == nil {
		return installed
	}
	out := installed[:0]
	for _, r := range installed {
		if r.Dst != nil && r.Dst.String() == target.Dst.String() {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (rs *routeSetup) rollback() {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for i := len(rs.installed) - 1; i >= 0; i-- {
		_ = netlink.RouteDel(&rs.installed[i])
	}
	rs.installed = nil
	rs.excludeHosts = make(map[string]net.IP)
}

func teardownTUNRouting(rs *routeSetup) {
	if rs == nil {
		return
	}
	rs.rollback()
}

func defaultRoute() (gw net.IP, linkIndex int, err error) {
	routes, err := netlink.RouteList(nil, syscall.AF_INET)
	if err != nil {
		return nil, 0, err
	}
	for _, r := range routes {
		if r.Dst == nil || r.Dst.String() == "0.0.0.0/0" {
			if r.Gw != nil {
				return r.Gw, r.LinkIndex, nil
			}
			if r.LinkIndex != 0 {
				return nil, r.LinkIndex, nil
			}
		}
	}
	return nil, 0, fmt.Errorf("no default IPv4 route found")
}

func hostRouteVia(ip net.IP, gw net.IP, linkIndex int) *netlink.Route {
	if ip == nil {
		return nil
	}
	if ip4 := ip.To4(); ip4 != nil {
		return &netlink.Route{
			Dst:       &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)},
			Gw:        gw,
			LinkIndex: linkIndex,
			Scope:     netlink.SCOPE_UNIVERSE,
		}
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return nil
	}
	return &netlink.Route{
		Dst:       &net.IPNet{IP: ip16, Mask: net.CIDRMask(128, 128)},
		Gw:        gw,
		LinkIndex: linkIndex,
		Scope:     netlink.SCOPE_UNIVERSE,
	}
}

func routeViaNet(n *net.IPNet, gw net.IP, linkIndex int) *netlink.Route {
	if n == nil {
		return nil
	}
	return &netlink.Route{
		Dst:       n,
		Gw:        gw,
		LinkIndex: linkIndex,
		Scope:     netlink.SCOPE_UNIVERSE,
	}
}

func routeExists(err error) bool {
	if err == nil {
		return true
	}
	if errno, ok := err.(syscall.Errno); ok && errno == syscall.EEXIST {
		return true
	}
	return false
}

func addrExists(err error) bool {
	return routeExists(err)
}
