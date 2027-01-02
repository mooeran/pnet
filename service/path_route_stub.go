//go:build !linux

package service

import (
	"net/netip"

	"pnet/config"
)

func pathRouteSafe(cfg config.VpnConfig, _ netip.Addr) bool {
	return !cfg.Enabled
}
