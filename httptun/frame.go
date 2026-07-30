package httptun

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	HeaderSize = 5
)

type FrameType uint8

const (
	FrameData FrameType = 0x00
	FrameFIN  FrameType = 0x01
	FrameRST  FrameType = 0x02
	FramePing FrameType = 0x03
	FramePong FrameType = 0x04
)

type Frame struct {
	Type    FrameType
	Payload []byte
}

func (t FrameType) Valid() bool {
	switch t {
	case FrameData, FrameFIN, FrameRST, FramePing, FramePong:
		return true
	default:
		return false
	}
}

func ReadFrame(r io.Reader, maxFrameSize int) (Frame, error) {
	if maxFrameSize <= 0 {
		return Frame{}, fmt.Errorf("maxFrameSize must be > 0")
	}

	var header [HeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Frame{}, err
	}

	typeVal := FrameType(header[0])
	if !typeVal.Valid() {
		return Frame{}, fmt.Errorf("invalid frame type %d", typeVal)
	}

	length := int(binary.BigEndian.Uint32(header[1:]))
	if length < 0 {
		return Frame{}, fmt.Errorf("invalid frame length %d", length)
	}
	if length > maxFrameSize {
		return Frame{}, fmt.Errorf("frame too large: %d > %d", length, maxFrameSize)
	}

	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Frame{Type: typeVal, Payload: payload}, nil
}

func WriteFrame(w io.Writer, typ FrameType, payload []byte, maxFrameSize int) error {
	if maxFrameSize <= 0 {
		return fmt.Errorf("maxFrameSize must be > 0")
	}
	if !typ.Valid() {
		return fmt.Errorf("invalid frame type %d", typ)
	}
	if len(payload) > maxFrameSize {
		return fmt.Errorf("frame too large: %d > %d", len(payload), maxFrameSize)
	}
	if typ != FrameData && len(payload) > 0 {
		return fmt.Errorf("frame type %d does not allow payload", typ)
	}

	var header [HeaderSize]byte
	header[0] = byte(typ)
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}
