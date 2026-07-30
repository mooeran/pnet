//go:build !linux && !darwin && !windows

package vpn

import "fmt"

type tunDevice struct{}

func openTUN(string, int) (*tunDevice, error) {
	return nil, fmt.Errorf("vpn TUN is not supported on this platform")
}

func (t *tunDevice) Name() (string, error)       { return "", fmt.Errorf("vpn: unsupported platform") }
func (t *tunDevice) MTU() (int, error)           { return 0, fmt.Errorf("vpn: unsupported platform") }
func (t *tunDevice) ReadPacket() ([]byte, error)  { return nil, fmt.Errorf("vpn: unsupported platform") }
func (t *tunDevice) WritePacket([]byte) error     { return fmt.Errorf("vpn: unsupported platform") }
func (t *tunDevice) Close() error                { return nil }
