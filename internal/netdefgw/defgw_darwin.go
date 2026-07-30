//go:build darwin

package netdefgw

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
)

func DefaultIPv4Gateway() (net.IP, error) {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "gateway:") {
			gw := strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
			ip := net.ParseIP(gw)
			if ip == nil {
				return nil, fmt.Errorf("invalid default gateway %q", gw)
			}
			ip4 := ip.To4()
			if ip4 == nil {
				return nil, fmt.Errorf("default gateway is not IPv4")
			}
			return ip4, nil
		}
	}
	return nil, fmt.Errorf("default gateway not found")
}
