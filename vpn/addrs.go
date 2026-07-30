package vpn

import (
	"net"
	"strconv"
	"strings"

	ma "github.com/multiformats/go-multiaddr"
)

// IPsFromMultiaddrStrings extracts unique IP addresses from libp2p multiaddr strings.
func IPsFromMultiaddrStrings(addrs []string) []net.IP {
	seen := make(map[string]struct{})
	var out []net.IP
	for _, raw := range addrs {
		maddr, err := ma.NewMultiaddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		for _, ip := range IPsFromMultiaddr(maddr) {
			key := ip.String()
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, ip)
		}
	}
	return out
}

// IPsFromMultiaddr returns IP values encoded in a multiaddr (/ip4, /ip6, /dnsaddr).
func IPsFromMultiaddr(maddr ma.Multiaddr) []net.IP {
	var out []net.IP
	ma.ForEach(maddr, func(c ma.Component) bool {
		switch c.Protocol().Code {
		case ma.P_IP4:
			if ip := net.ParseIP(c.Value()).To4(); ip != nil {
				out = append(out, ip)
			}
		case ma.P_IP6:
			if ip := net.ParseIP(c.Value()); ip != nil {
				out = append(out, ip)
			}
		case ma.P_DNS, ma.P_DNS4, ma.P_DNS6, ma.P_DNSADDR:
			host := c.Value()
			if strings.Contains(host, "/") {
				if m, err := ma.NewMultiaddr(host); err == nil {
					out = append(out, IPsFromMultiaddr(m)...)
				}
				return false
			}
			if ips, err := net.LookupIP(host); err == nil {
				for _, ip := range ips {
					out = append(out, ip)
				}
			}
		}
		return false
	})
	return out
}

// CollectP2PExcludeIPs gathers addresses that must not be routed via the VPN TUN.
func CollectP2PExcludeIPs(bootAddrs, listenAddrs, externalAddrs, hostAddrs, gatewayAddrs, extra []string) []net.IP {
	var all []string
	all = append(all, bootAddrs...)
	all = append(all, listenAddrs...)
	all = append(all, externalAddrs...)
	all = append(all, hostAddrs...)
	all = append(all, gatewayAddrs...)
	all = append(all, extra...)
	return IPsFromMultiaddrStrings(all)
}

// FilterExcludeConflicts drops unusable or VPN-routed IPs from P2P exclude candidates.
// Registry refresh can surface a peer's VPN address; excluding it via /32 would override
// split-tunnel routes and break traffic to the VPN subnet.
func FilterExcludeConflicts(ips []net.IP, vpnRoutes []string) []net.IP {
	var routeNets []*net.IPNet
	if len(vpnRoutes) > 0 {
		var err error
		routeNets, err = ParseRoutePrefixes(vpnRoutes)
		if err != nil {
			routeNets = nil
		}
	}
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if !isUsableP2PExcludeIP(ip) {
			continue
		}
		if ipContainedInAny(ip, routeNets) {
			continue
		}
		out = append(out, ip)
	}
	return out
}

func isUsableP2PExcludeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		return !ip4.Equal(net.IPv4zero)
	}
	return !ip.Equal(net.IPv6unspecified)
}

func ipContainedInAny(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// ParseRoutePrefixes parses CIDR strings for VPN split routes or excludes.
func ParseRoutePrefixes(cidrs []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if ip := net.ParseIP(s); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				s = s + "/" + strconv.Itoa(bits)
			}
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

// ContainsDefaultRoute reports whether any prefix is a full default route.
func ContainsDefaultRoute(cidrs []string) bool {
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		switch s {
		case "0.0.0.0/0", "::/0", "0.0.0.0", "::":
			return true
		}
	}
	return false
}
