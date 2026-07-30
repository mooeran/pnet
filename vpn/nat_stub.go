//go:build !linux

package vpn

func EnableGatewayNAT(string) error { return nil }
