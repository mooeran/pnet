//go:build windows

package vpn

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
)

type routeSetup struct {
	mu           sync.Mutex
	tunName      string
	excludeHosts map[string]net.IP
}

func setupTUNRouting(tunName, address string, routes, excludeCIDRs []string, excludeHosts []net.IP) (*routeSetup, error) {
	rs := &routeSetup{tunName: tunName, excludeHosts: make(map[string]net.IP)}
	ifIdx, err := windowsInterfaceIndex(tunName)
	if err != nil {
		return nil, err
	}
	for _, cidr := range routes {
		if err := windowsRouteAdd(cidr, ifIdx); err != nil {
			return nil, err
		}
	}
	for _, cidr := range excludeCIDRs {
		if err := windowsExcludeCIDR(cidr); err != nil {
			return nil, err
		}
	}
	for _, ip := range excludeHosts {
		if err := rs.addExcludeHostLocked(ip); err != nil {
			return nil, err
		}
	}
	return rs, nil
}

func windowsInterfaceIndex(name string) (string, error) {
	out, err := exec.Command("netsh", "interface", "ipv4", "show", "interfaces").Output()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, name) {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				return fields[0], nil
			}
		}
	}
	return "", fmt.Errorf("interface %s not found", name)
}

func windowsRouteAdd(cidr, ifIdx string) error {
	_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return err
	}
	mask := net.IP(ipNet.Mask).String()
	return exec.Command("route", "ADD", ipNet.IP.String(), "MASK", mask, "0.0.0.0", "IF", ifIdx).Run()
}

func windowsExcludeCIDR(cidr string) error {
	_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return err
	}
	mask := net.IP(ipNet.Mask).String()
	return exec.Command("route", "ADD", ipNet.IP.String(), "MASK", mask, "0.0.0.0").Run()
}

func (rs *routeSetup) syncExcludeHosts(hosts []net.IP) error {
	if rs == nil {
		return nil
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	want := make(map[string]net.IP)
	for _, ip := range hosts {
		if ip != nil {
			want[ip.String()] = ip
		}
	}
	for key, ip := range want {
		if _, ok := rs.excludeHosts[key]; !ok {
			if err := rs.addExcludeHostLocked(ip); err != nil {
				return err
			}
		}
	}
	for key, ip := range rs.excludeHosts {
		if _, keep := want[key]; !keep {
			_ = rs.delExcludeHostLocked(ip)
		}
	}
	return nil
}

func (rs *routeSetup) addExcludeHostLocked(ip net.IP) error {
	host := ip.String()
	if err := exec.Command("route", "ADD", host, "MASK", "255.255.255.255", "0.0.0.0").Run(); err != nil {
		return fmt.Errorf("exclude host %s: %w", host, err)
	}
	rs.excludeHosts[host] = ip
	return nil
}

func (rs *routeSetup) delExcludeHostLocked(ip net.IP) error {
	host := ip.String()
	_ = exec.Command("route", "DELETE", host).Run()
	delete(rs.excludeHosts, host)
	return nil
}

func (rs *routeSetup) rollback() {}

func teardownTUNRouting(rs *routeSetup) {
	if rs != nil {
		rs.rollback()
	}
}
