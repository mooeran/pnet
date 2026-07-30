//go:build linux

package vpn

import (
	"fmt"
	"os/exec"
	"strings"
)

// EnableGatewayNAT turns on IPv4 forwarding and MASQUERADE for the VPN interface egress.
func EnableGatewayNAT(tunName string) error {
	if err := exec.Command("sysctl", "-w", "net.ipv4.ip_forward=1").Run(); err != nil {
		return fmt.Errorf("sysctl ip_forward: %w", err)
	}
	outIface, err := defaultEgressInterface()
	if err != nil {
		return err
	}
	// Idempotent-ish NAT rule for VPN-sourced traffic leaving via WAN.
	check := exec.Command("iptables", "-t", "nat", "-C", "POSTROUTING", "-o", outIface, "-j", "MASQUERADE")
	if check.Run() != nil {
		add := exec.Command("iptables", "-t", "nat", "-A", "POSTROUTING", "-o", outIface, "-j", "MASQUERADE")
		if err := add.Run(); err != nil {
			return fmt.Errorf("iptables MASQUERADE: %w", err)
		}
	}
	_ = tunName
	return nil
}

func defaultEgressInterface() (string, error) {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(out))
	for i, f := range fields {
		if f == "dev" && i+1 < len(fields) {
			return fields[i+1], nil
		}
	}
	return "", fmt.Errorf("cannot determine default egress interface")
}
