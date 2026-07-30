package service

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestDeriveObfsKeyExplicit(t *testing.T) {
	expected := [32]byte{}
	for i := range expected {
		expected[i] = byte(i)
	}
	keyHex := hex.EncodeToString(expected[:])

	actual, err := deriveObfsKey(keyHex, nil)
	if err != nil {
		t.Fatalf("derive explicit obfs key: %v", err)
	}
	if actual != expected {
		t.Fatalf("explicit obfs key mismatch: got %x want %x", actual, expected)
	}
}

func TestDeriveObfsKeyFromCAFilesOrderIndependent(t *testing.T) {
	dir := t.TempDir()
	ca1 := filepath.Join(dir, "ca1.pem")
	ca2 := filepath.Join(dir, "ca2.pem")
	if err := os.WriteFile(ca1, []byte("ca-one"), 0o600); err != nil {
		t.Fatalf("write ca1: %v", err)
	}
	if err := os.WriteFile(ca2, []byte("ca-two"), 0o600); err != nil {
		t.Fatalf("write ca2: %v", err)
	}

	keyAB, err := deriveObfsKey("", []string{ca1, ca2})
	if err != nil {
		t.Fatalf("derive key AB: %v", err)
	}
	keyBA, err := deriveObfsKey("", []string{ca2, ca1})
	if err != nil {
		t.Fatalf("derive key BA: %v", err)
	}
	if keyAB != keyBA {
		t.Fatalf("CA-derived obfs key should be order-independent: %x != %x", keyAB, keyBA)
	}
}
