//go:build windows

package vpn

import (
	"fmt"

	"golang.zx2c4.com/wireguard/tun"
)

type tunDevice struct {
	dev tun.Device
}

func openTUN(name string, mtu int) (*tunDevice, error) {
	if mtu <= 0 {
		mtu = 1420
	}
	name = normalizeTUNName(name)
	dev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("create tun %q: %w%s", name, err, tunPlatformHint())
	}
	return &tunDevice{dev: dev}, nil
}

func (t *tunDevice) Name() (string, error) {
	return t.dev.Name()
}

func (t *tunDevice) MTU() (int, error) {
	return t.dev.MTU()
}

func (t *tunDevice) ReadPacket() ([]byte, error) {
	bufs := make([][]byte, 1)
	bufs[0] = make([]byte, maxFrameSize+100)
	sizes := make([]int, 1)
	n, err := t.dev.Read(bufs, sizes, 0)
	if err != nil || n == 0 {
		return nil, err
	}
	pkt := make([]byte, sizes[0])
	copy(pkt, bufs[0][:sizes[0]])
	return pkt, nil
}

func (t *tunDevice) WritePacket(pkt []byte) error {
	bufs := [][]byte{pkt}
	_, err := t.dev.Write(bufs, 0)
	return err
}

func (t *tunDevice) Close() error {
	return t.dev.Close()
}
