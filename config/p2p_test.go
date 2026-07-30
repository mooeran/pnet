package config

import (
	"strings"
	"testing"
	"time"
)

func TestTunnelIdlePolicyDefaults(t *testing.T) {
	policy, err := (P2PConfig{}).TunnelIdlePolicy()
	if err != nil {
		t.Fatal(err)
	}
	if policy.NormalTimeout != 10*time.Minute {
		t.Fatalf("NormalTimeout = %s, want 10m", policy.NormalTimeout)
	}
	if policy.PressureTimeout != 2*time.Minute {
		t.Fatalf("PressureTimeout = %s, want 2m", policy.PressureTimeout)
	}
	if policy.CriticalTimeout != time.Minute {
		t.Fatalf("CriticalTimeout = %s, want 1m", policy.CriticalTimeout)
	}
	if policy.PressureRatio != 0.70 || policy.CriticalRatio != 0.90 {
		t.Fatalf("ratios = %v/%v, want 0.70/0.90", policy.PressureRatio, policy.CriticalRatio)
	}
}

func TestTunnelIdlePolicyValidation(t *testing.T) {
	tests := []struct {
		name string
		cfg  P2PConfig
		want string
	}{
		{name: "invalid duration", cfg: P2PConfig{TunnelIdleTimeout: "bad"}, want: "tunnel_idle_timeout"},
		{name: "pressure longer than normal", cfg: P2PConfig{TunnelIdleTimeout: "1m", TunnelIdlePressureTimeout: "2m"}, want: "pressure_timeout"},
		{name: "critical longer than pressure", cfg: P2PConfig{TunnelIdlePressureTimeout: "1m", TunnelIdleCriticalTimeout: "2m"}, want: "critical_timeout"},
		{name: "invalid pressure ratio", cfg: P2PConfig{TunnelIdlePressureRatio: 1}, want: "pressure_ratio"},
		{name: "invalid critical ratio", cfg: P2PConfig{TunnelIdlePressureRatio: 0.8, TunnelIdleCriticalRatio: 0.7}, want: "critical_ratio"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.cfg.TunnelIdlePolicy()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("TunnelIdlePolicy() error = %v, want %q", err, tt.want)
			}
		})
	}
}
