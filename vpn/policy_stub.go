//go:build !linux

package vpn

import "fmt"

type PolicyState struct{}

func DefaultFwMark(cfgMark uint32) uint32 {
	if cfgMark != 0 {
		return cfgMark
	}
	return 0x504e54
}

func DefaultRoutingTable(cfgTable int) int {
	if cfgTable > 0 {
		return cfgTable
	}
	return 2022
}

func SetupP2PPolicyRouting(uint32, int, string, bool) (*PolicyState, error) {
	return nil, fmt.Errorf("vpn policy routing requires linux")
}

func (ps *PolicyState) Teardown() {}
