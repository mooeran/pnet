package httptun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

var errInvalidFrame = errors.New("invalid frame type or length")
var errExtraBody = errors.New("extra bytes after terminal frame")

const (
	HeaderSize = 5

	secretSize        = 32
	downTokenSize     = 16
	defaultUploadSize = 1 << 20
	minUploadSize     = 64 << 10
	maxUploadSize     = 64 << 20
	defaultFrameSize  = 64 << 10
	maxFrameSizeLimit = 64 << 20
)

type FrameType uint8

const (
	FrameData   FrameType = 0x00
	FrameFIN    FrameType = 0x01
	FrameRST    FrameType = 0x02
	FramePing   FrameType = 0x03
	FrameRotate FrameType = 0x05
	FrameACK    FrameType = 0x06
	FrameAuth   FrameType = 0x07
)

type Frame struct {
	Type    FrameType
	Payload []byte
}

func validSize(typ FrameType, n uint32, maxData int) bool {
	switch typ {
	case FrameData:
		return n > 0 && uint64(n) <= uint64(maxData)
	case FrameFIN, FrameRST, FramePing:
		return n == 0
	case FrameRotate:
		return n == downTokenSize
	case FrameACK:
		return n == 8
	case FrameAuth:
		return n == secretSize
	default:
		return false
	}
}

func readFrame(r io.Reader, maxData int, allowed ...FrameType) (Frame, error) {
	var header [HeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Frame{}, err
	}
	typ := FrameType(header[0])
	n := binary.BigEndian.Uint32(header[1:])
	for _, want := range allowed {
		if typ == want && validSize(typ, n, maxData) {
			f := Frame{Type: typ, Payload: make([]byte, n)}
			_, err := io.ReadFull(r, f.Payload)
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return f, err
		}
	}
	return Frame{}, errInvalidFrame
}

func appendFrameHeader(dst []byte, typ FrameType, size int) []byte {
	return binary.BigEndian.AppendUint32(append(dst, byte(typ)), uint32(size))
}

func appendFrame(dst []byte, typ FrameType, payload []byte) []byte {
	return append(appendFrameHeader(dst, typ, len(payload)), payload...)
}

func writeFrame(w io.Writer, typ FrameType, payload []byte) error {
	var header [HeaderSize]byte
	if err := writeAll(w, appendFrameHeader(header[:0], typ, len(payload))); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	return writeAll(w, payload)
}

func writeAll(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func closeWrite(conn net.Conn) error {
	if half, ok := conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return fmt.Errorf("connection does not support CloseWrite")
}
