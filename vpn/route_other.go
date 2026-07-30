//go:build !linux && !darwin && !windows

package vpn

import (
	"fmt"
	"net"
)

type routeSetup struct{}

func setupTUNRouting(string, string, []string, []string, []net.IP) (*routeSetup, error) {
	return nil, fmt.Errorf("vpn routing is not supported on this platform")
}

func (rs *routeSetup) syncExcludeHosts([]net.IP) error { return nil }

func teardownTUNRouting(*routeSetup) {}
