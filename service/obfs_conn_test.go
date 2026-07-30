package service

import (
	"bytes"
	"net"
	"testing"
)

func TestObfsConnRoundTrip(t *testing.T) {
	key := [32]byte{}
	for i := range key {
		key[i] = byte(i + 1)
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	client := newObfsConn(left, key, true)
	server := newObfsConn(right, key, false)

	payload := bytes.Repeat([]byte("abc123XYZ"), 73)
	errCh := make(chan error, 1)
	go func() {
		_, err := client.Write(payload)
		errCh <- err
	}()

	got := make([]byte, len(payload))
	read := 0
	for read < len(payload) {
		n, err := server.Read(got[read:])
		if err != nil {
			t.Errorf("server read: %v", err)
			return
		}
		read += n
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch")
	}
}

func TestObfsConnShortReadsBuffered(t *testing.T) {
	key := [32]byte{}
	for i := range key {
		key[i] = byte(255 - i)
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	client := newObfsConn(left, key, true)
	server := newObfsConn(right, key, false)

	payload := []byte("hello buffered world")
	errCh := make(chan error, 1)
	go func() {
		_, err := client.Write(payload)
		errCh <- err
	}()

	part1 := make([]byte, 5)
	n1, err := server.Read(part1)
	if err != nil {
		t.Fatalf("read part1: %v", err)
	}
	part2 := make([]byte, len(payload)-n1)
	n2, err := server.Read(part2)
	if err != nil {
		t.Fatalf("read part2: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client write: %v", err)
	}
	got := append(part1[:n1], part2[:n2]...)
	if !bytes.Equal(got, payload) {
		t.Fatalf("buffered payload mismatch: got=%q want=%q", string(got), string(payload))
	}
}

func TestRandomObfsPaddingProfileConservativeNormalPhase(t *testing.T) {
	for i := 0; i < 256; i++ {
		profile := randomObfsPaddingProfile()
		if profile.startupFrames != 4 {
			t.Fatalf("unexpected startup frames: %d", profile.startupFrames)
		}
		if profile.normalMin != 0 {
			t.Fatalf("normal min should stay at zero, got %d", profile.normalMin)
		}
		if profile.normalMax != 8 {
			t.Fatalf("unexpected normal max: %d", profile.normalMax)
		}
	}
}
