package config

import (
	"fmt"
	"strings"
	"time"
)

type TunnelIdlePolicy struct {
	NormalTimeout   time.Duration
	PressureTimeout time.Duration
	CriticalTimeout time.Duration
	PressureRatio   float64
	CriticalRatio   float64
}

func (c P2PConfig) TunnelIdlePolicy() (TunnelIdlePolicy, error) {
	normal, err := parseP2PDuration(c.TunnelIdleTimeout, 10*time.Minute)
	if err != nil {
		return TunnelIdlePolicy{}, fmt.Errorf("p2p.tunnel_idle_timeout: %w", err)
	}
	pressure, err := parseP2PDuration(c.TunnelIdlePressureTimeout, 2*time.Minute)
	if err != nil {
		return TunnelIdlePolicy{}, fmt.Errorf("p2p.tunnel_idle_pressure_timeout: %w", err)
	}
	critical, err := parseP2PDuration(c.TunnelIdleCriticalTimeout, time.Minute)
	if err != nil {
		return TunnelIdlePolicy{}, fmt.Errorf("p2p.tunnel_idle_critical_timeout: %w", err)
	}
	if pressure > normal {
		return TunnelIdlePolicy{}, fmt.Errorf("p2p.tunnel_idle_pressure_timeout must be <= tunnel_idle_timeout")
	}
	if critical > pressure {
		return TunnelIdlePolicy{}, fmt.Errorf("p2p.tunnel_idle_critical_timeout must be <= tunnel_idle_pressure_timeout")
	}

	pressureRatio := c.TunnelIdlePressureRatio
	if pressureRatio == 0 {
		pressureRatio = 0.70
	}
	criticalRatio := c.TunnelIdleCriticalRatio
	if criticalRatio == 0 {
		criticalRatio = 0.90
	}
	if pressureRatio <= 0 || pressureRatio >= 1 {
		return TunnelIdlePolicy{}, fmt.Errorf("p2p.tunnel_idle_pressure_ratio must be > 0 and < 1")
	}
	if criticalRatio <= pressureRatio || criticalRatio > 1 {
		return TunnelIdlePolicy{}, fmt.Errorf("p2p.tunnel_idle_critical_ratio must be > tunnel_idle_pressure_ratio and <= 1")
	}

	return TunnelIdlePolicy{
		NormalTimeout:   normal,
		PressureTimeout: pressure,
		CriticalTimeout: critical,
		PressureRatio:   pressureRatio,
		CriticalRatio:   criticalRatio,
	}, nil
}

func parseP2PDuration(raw string, defaultValue time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultValue, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, err
	}
	if value <= 0 {
		return 0, fmt.Errorf("must be > 0")
	}
	return value, nil
}
