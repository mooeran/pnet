//go:build linux

package netdefgw

import (
	"testing"
)

func TestDefaultIPv4Gateway(t *testing.T) {
	ip, err := DefaultIPv4Gateway()
	if err != nil {
		t.Fatalf("DefaultIPv4Gateway: %v", err)
	}
	if ip.To4() == nil {
		t.Fatalf("expected IPv4 gateway, got %v", ip)
	}
	if ip.IsUnspecified() {
		t.Fatalf("gateway must not be unspecified")
	}
}
