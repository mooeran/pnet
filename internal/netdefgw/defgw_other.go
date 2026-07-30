//go:build !linux && !darwin && !windows

package netdefgw

import (
	"fmt"
	"net"
)

func DefaultIPv4Gateway() (net.IP, error) {
	return nil, fmt.Errorf("default gateway detection is not supported on this platform")
}
