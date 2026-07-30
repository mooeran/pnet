package vpn

import (
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	pkt := []byte{0x45, 0x00, 0x00, 0x1c, 0x01, 0x02, 0x03, 0x04}
	var buf bytes.Buffer
	if err := writeFrame(&buf, pkt); err != nil {
		t.Fatal(err)
	}
	got, err := readFrame(&buf, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pkt, got) {
		t.Fatalf("got %x want %x", got, pkt)
	}
}

func TestContainsDefaultRoute(t *testing.T) {
	if !ContainsDefaultRoute([]string{"10.0.0.0/8", "0.0.0.0/0"}) {
		t.Fatal("expected default detection")
	}
	if ContainsDefaultRoute([]string{"10.0.0.0/8"}) {
		t.Fatal("unexpected default")
	}
}
