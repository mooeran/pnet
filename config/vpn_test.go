package config

import "testing"

func TestVpnConfigValidateClient(t *testing.T) {
	cfg := VpnConfig{
		Enabled:         true,
		Role:            "client",
		Address:         "10.88.0.2/32",
		GatewayPeerName: "gw",
		Routes:          []string{"10.0.0.0/8"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Routes = []string{"0.0.0.0/0"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected default route rejection")
	}
}

func TestVpnConfigAllowDefaultRequiresPolicy(t *testing.T) {
	cfg := VpnConfig{
		Enabled:           true,
		Role:              "client",
		Address:           "10.88.0.2/32",
		GatewayPeerName:   "gw",
		AllowDefaultRoute: true,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("allow_default_route implies policy_routing: %v", err)
	}
	if !cfg.PolicyRoutingEnabled() {
		t.Fatal("policy routing should default on with allow_default_route")
	}
	off := false
	cfg.PolicyRouting = &off
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when policy_routing disabled with allow_default_route")
	}
}

func TestVpnConfigValidateGateway(t *testing.T) {
	cfg := VpnConfig{
		Enabled: true,
		Role:    "gateway",
		Network: "10.88.0.0/24",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}
