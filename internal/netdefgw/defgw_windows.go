//go:build windows

package netdefgw

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
)

func DefaultIPv4Gateway() (net.IP, error) {
	out, err := exec.Command("route", "PRINT", "-4").Output()
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 3 {
			continue
		}
		if fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		ip := net.ParseIP(fields[2])
		if ip == nil {
			continue
		}
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		return ip4, nil
	}
	return nil, fmt.Errorf("no default IPv4 route found")
}
