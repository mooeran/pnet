package config

import (
	"fmt"
	"net"
	"strings"
)

func (v VpnConfig) Validate() error {
	if !v.Enabled {
		return nil
	}
	role := strings.ToLower(strings.TrimSpace(v.Role))
	switch role {
	case "client":
		return v.validateClient()
	case "gateway":
		return v.validateGateway()
	default:
		return fmt.Errorf("vpn.role must be client or gateway, got %q", v.Role)
	}
}

func (v VpnConfig) validateClient() error {
	if strings.TrimSpace(v.GatewayPeerName) == "" {
		return fmt.Errorf("vpn.gateway_peername is required for client role")
	}
	if strings.TrimSpace(v.Address) == "" {
		return fmt.Errorf("vpn.address is required for client role")
	}
	if _, _, err := net.ParseCIDR(v.Address); err != nil {
		return fmt.Errorf("vpn.address: %w", err)
	}
	if !v.AllowDefaultRoute {
		if len(v.Routes) == 0 {
			return fmt.Errorf("vpn.routes must contain at least one prefix for split tunnel")
		}
		if containsDefaultRoute(v.Routes) {
			return fmt.Errorf("vpn.routes must not contain default route; set allow_default_route to override")
		}
	} else {
		if !v.PolicyRoutingEnabled() {
			return fmt.Errorf("allow_default_route requires policy_routing: true")
		}
	}
	for _, r := range v.Routes {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(r)); err != nil {
			return fmt.Errorf("vpn.routes invalid %q: %w", r, err)
		}
	}
	return nil
}

func (v VpnConfig) validateGateway() error {
	if strings.TrimSpace(v.Network) == "" {
		return fmt.Errorf("vpn.network is required for gateway role")
	}
	if _, _, err := net.ParseCIDR(v.Network); err != nil {
		return fmt.Errorf("vpn.network: %w", err)
	}
	if strings.TrimSpace(v.Address) != "" {
		if _, _, err := net.ParseCIDR(v.Address); err != nil {
			return fmt.Errorf("vpn.address: %w", err)
		}
	}
	return nil
}

func containsDefaultRoute(routes []string) bool {
	for _, raw := range routes {
		s := strings.TrimSpace(raw)
		switch s {
		case "0.0.0.0/0", "::/0":
			return true
		}
		if strings.HasPrefix(s, "0.0.0.0/") || s == "0.0.0.0" {
			if strings.TrimSuffix(s, "/0") == "0.0.0.0" || s == "0.0.0.0/0" {
				return true
			}
		}
	}
	return false
}
