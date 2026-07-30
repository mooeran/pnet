package httptun

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestFrameRoundTripData(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte("hello")
	if err := WriteFrame(&buf, FrameData, payload, 1024); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	f, err := ReadFrame(&buf, 1024)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	if f.Type != FrameData {
		t.Fatalf("unexpected frame type: %v", f.Type)
	}
	if string(f.Payload) != "hello" {
		t.Fatalf("unexpected payload: %q", string(f.Payload))
	}
}

func TestWriteFrameRejectsPayloadOnControlFrame(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, FrameFIN, []byte("x"), 1024); err == nil {
		t.Fatal("expected error for control frame payload")
	}
}

func TestReadFrameRejectsInvalidType(t *testing.T) {
	raw := []byte{0x9f, 0, 0, 0, 0}
	_, err := ReadFrame(bytes.NewReader(raw), 1024)
	if err == nil {
		t.Fatal("expected invalid frame type error")
	}
}

func TestReadFrameRejectsOversized(t *testing.T) {
	raw := []byte{byte(FrameData), 0, 0, 4, 1}
	_, err := ReadFrame(bytes.NewReader(raw), 1024)
	if err == nil {
		t.Fatal("expected oversized frame error")
	}
}

func TestReadFrameTruncatedPayload(t *testing.T) {
	raw := []byte{byte(FrameData), 0, 0, 0, 2, 0x01}
	_, err := ReadFrame(bytes.NewReader(raw), 1024)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
	}
}
