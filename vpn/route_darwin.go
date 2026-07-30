//go:build darwin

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
	installed    []string // shell commands for rollback logging; routes removed by spec
}

func setupTUNRouting(tunName, address string, routes, excludeCIDRs []string, excludeHosts []net.IP) (*routeSetup, error) {
	if _, _, err := net.ParseCIDR(address); err != nil {
		return nil, fmt.Errorf("parse address %s: %w", address, err)
	}
	rs := &routeSetup{tunName: tunName, excludeHosts: make(map[string]net.IP)}
	for _, cidr := range routes {
		if err := exec.Command("route", "-n", "add", cidr, "-interface", tunName).Run(); err != nil {
			rs.rollback()
			return nil, fmt.Errorf("route add %s: %w", cidr, err)
		}
		rs.installed = append(rs.installed, "net:"+cidr)
	}
	for _, cidr := range excludeCIDRs {
		if err := addDarwinExcludeCIDR(cidr); err != nil {
			rs.rollback()
			return nil, err
		}
	}
	for _, ip := range excludeHosts {
		if err := rs.addExcludeHostLocked(ip); err != nil {
			rs.rollback()
			return nil, err
		}
	}
	return rs, nil
}

func addDarwinExcludeCIDR(cidr string) error {
	_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return err
	}
	gw, err := darwinDefaultGateway()
	if err != nil {
		return err
	}
	return exec.Command("route", "-n", "add", n.String(), gw).Run()
}

func darwinDefaultGateway() (string, error) {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "gateway:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "gateway:")), nil
		}
	}
	return "", fmt.Errorf("default gateway not found")
}

func (rs *routeSetup) syncExcludeHosts(hosts []net.IP) error {
	if rs == nil {
		return nil
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	want := make(map[string]net.IP, len(hosts))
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
	gw, err := darwinDefaultGateway()
	if err != nil {
		return err
	}
	host := ip.String()
	if err := exec.Command("route", "-n", "add", "-host", host, gw).Run(); err != nil {
		return fmt.Errorf("exclude host %s: %w", host, err)
	}
	rs.excludeHosts[host] = ip
	rs.installed = append(rs.installed, "host:"+host)
	return nil
}

func (rs *routeSetup) delExcludeHostLocked(ip net.IP) error {
	host := ip.String()
	gw, _ := darwinDefaultGateway()
	_ = exec.Command("route", "-n", "delete", "-host", host, gw).Run()
	delete(rs.excludeHosts, host)
	return nil
}

func (rs *routeSetup) rollback() {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for i := len(rs.installed) - 1; i >= 0; i-- {
		entry := rs.installed[i]
		if strings.HasPrefix(entry, "net:") {
			cidr := strings.TrimPrefix(entry, "net:")
			_ = exec.Command("route", "-n", "delete", cidr, "-interface", rs.tunName).Run()
		}
		if strings.HasPrefix(entry, "host:") {
			host := strings.TrimPrefix(entry, "host:")
			_ = exec.Command("route", "-n", "delete", "-host", host).Run()
		}
	}
	rs.installed = nil
	rs.excludeHosts = make(map[string]net.IP)
}

func teardownTUNRouting(rs *routeSetup) {
	if rs != nil {
		rs.rollback()
	}
}
