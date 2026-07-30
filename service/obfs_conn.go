package service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/hkdf"
)

// obfsConn wraps a net.Conn with connection-scoped ChaCha20 stream obfuscation.
//
// Handshake:
//   - outbound side writes a 16-byte random session nonce once
//   - inbound side reads that nonce once
//   - both sides derive c2s / s2c stream keys from the global obfs key
//
// Encrypted record format (inside the ChaCha20 stream):
//
//	[2B dataLen uint16LE] [2B paddingLen uint16LE] [data] [random padding]
//
// The record metadata is encrypted as part of the stream, so passive sniffers
// cannot observe the real payload length. QUIC connections are NOT wrapped.
// obfs itself no longer provides an authentication boundary; integrity remains
// enforced by the upper biztls layer.
type obfsConn struct {
	net.Conn
	key      [32]byte
	isClient bool

	handshakeMu  sync.Mutex
	handshakeErr error
	handshakeOK  bool

	readMu      sync.Mutex
	writeMu     sync.Mutex
	readStream  *chacha20.Cipher
	writeStream *chacha20.Cipher
	readBuf     []byte
	frameSeq    uint64
	profile     obfsPaddingProfile
}

type obfsPaddingProfile struct {
	startupFrames uint64
	startupMin    int
	startupMax    int
	normalMin     int
	normalMax     int
}

const (
	obfsSessionNonceLen = 16
	obfsStreamNonceLen  = 12
	obfsHeaderLen       = 4
	obfsMaxPayloadLen   = 0xffff
	obfsMaxPaddingLen   = 0xffff
	obfsMaxRecordLen    = 256 * 1024
)

func newObfsConn(inner net.Conn, key [32]byte, isClient bool) net.Conn {
	return &obfsConn{
		Conn:     inner,
		key:      key,
		isClient: isClient,
		profile:  randomObfsPaddingProfile(),
	}
}

func (c *obfsConn) Read(buf []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if err := c.ensureHandshakeForRead(); err != nil {
		return 0, err
	}

	if len(c.readBuf) > 0 {
		n := copy(buf, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}

	var encHeader [obfsHeaderLen]byte
	if _, err := io.ReadFull(c.Conn, encHeader[:]); err != nil {
		return 0, err
	}
	decHeader := encHeader
	c.readStream.XORKeyStream(decHeader[:], decHeader[:])
	dataLen := int(binary.LittleEndian.Uint16(decHeader[0:2]))
	padLen := int(binary.LittleEndian.Uint16(decHeader[2:4]))
	if dataLen < 0 || padLen < 0 || dataLen > obfsMaxPayloadLen || padLen > obfsMaxPaddingLen {
		return 0, fmt.Errorf("obfs read: invalid record header dataLen=%d padLen=%d", dataLen, padLen)
	}
	recordLen := dataLen + padLen
	if recordLen > obfsMaxRecordLen {
		return 0, fmt.Errorf("obfs read: record too large (%d bytes)", recordLen)
	}

	record := make([]byte, recordLen)
	if _, err := io.ReadFull(c.Conn, record); err != nil {
		return 0, err
	}
	c.readStream.XORKeyStream(record, record)

	payload := record[:dataLen]
	n := copy(buf, payload)
	if n < len(payload) {
		c.readBuf = append(c.readBuf[:0], payload[n:]...)
	}
	return n, nil
}

func (c *obfsConn) Write(payload []byte) (int, error) {
	if len(payload) > obfsMaxPayloadLen {
		return 0, fmt.Errorf("obfs write: payload too large (%d bytes)", len(payload))
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := c.ensureHandshakeForWrite(); err != nil {
		return 0, err
	}

	padLen, err := c.nextPaddingLen(len(payload))
	if err != nil {
		return 0, err
	}
	if padLen > obfsMaxPaddingLen {
		return 0, fmt.Errorf("obfs write: padding too large (%d bytes)", padLen)
	}

	record := make([]byte, obfsHeaderLen+len(payload)+padLen)
	binary.LittleEndian.PutUint16(record[0:2], uint16(len(payload)))
	binary.LittleEndian.PutUint16(record[2:4], uint16(padLen))
	copy(record[obfsHeaderLen:], payload)
	if padLen > 0 {
		if _, err := rand.Read(record[obfsHeaderLen+len(payload):]); err != nil {
			return 0, fmt.Errorf("obfs write: random padding: %w", err)
		}
	}
	c.writeStream.XORKeyStream(record, record)
	if _, err := c.Conn.Write(record); err != nil {
		return 0, err
	}
	c.frameSeq++
	return len(payload), nil
}

func (c *obfsConn) ensureHandshakeForRead() error {
	return c.ensureHandshake(false)
}

func (c *obfsConn) ensureHandshakeForWrite() error {
	return c.ensureHandshake(true)
}

func (c *obfsConn) ensureHandshake(fromWrite bool) error {
	c.handshakeMu.Lock()
	defer c.handshakeMu.Unlock()
	if c.handshakeOK || c.handshakeErr != nil {
		return c.handshakeErr
	}

	var sessionNonce [obfsSessionNonceLen]byte
	if c.isClient {
		if _, err := rand.Read(sessionNonce[:]); err != nil {
			c.handshakeErr = fmt.Errorf("obfs handshake: generate session nonce: %w", err)
			return c.handshakeErr
		}
		if _, err := c.Conn.Write(sessionNonce[:]); err != nil {
			c.handshakeErr = fmt.Errorf("obfs handshake: write session nonce: %w", err)
			return c.handshakeErr
		}
	} else {
		if fromWrite {
			// Server-side write before any read is not expected in the biztls flow.
			// Read the peer nonce now so the connection can still proceed safely.
		}
		if _, err := io.ReadFull(c.Conn, sessionNonce[:]); err != nil {
			c.handshakeErr = fmt.Errorf("obfs handshake: read session nonce: %w", err)
			return c.handshakeErr
		}
	}

	readKey, readNonce, writeKey, writeNonce, err := deriveObfsStreams(c.key, sessionNonce, c.isClient)
	if err != nil {
		c.handshakeErr = err
		return c.handshakeErr
	}
	readStream, err := chacha20.NewUnauthenticatedCipher(readKey[:], readNonce[:])
	if err != nil {
		c.handshakeErr = fmt.Errorf("obfs handshake: create read stream: %w", err)
		return c.handshakeErr
	}
	writeStream, err := chacha20.NewUnauthenticatedCipher(writeKey[:], writeNonce[:])
	if err != nil {
		c.handshakeErr = fmt.Errorf("obfs handshake: create write stream: %w", err)
		return c.handshakeErr
	}
	c.readStream = readStream
	c.writeStream = writeStream
	c.handshakeOK = true
	return nil
}

func deriveObfsStreams(globalKey [32]byte, sessionNonce [obfsSessionNonceLen]byte, isClient bool) (readKey [32]byte, readNonce [obfsStreamNonceLen]byte, writeKey [32]byte, writeNonce [obfsStreamNonceLen]byte, err error) {
	c2sKey, err := deriveObfsBytes(globalKey[:], sessionNonce[:], "pnet-obfs-c2s-key", len(readKey))
	if err != nil {
		return readKey, readNonce, writeKey, writeNonce, fmt.Errorf("derive c2s key: %w", err)
	}
	c2sNonce, err := deriveObfsBytes(globalKey[:], sessionNonce[:], "pnet-obfs-c2s-nonce", len(readNonce))
	if err != nil {
		return readKey, readNonce, writeKey, writeNonce, fmt.Errorf("derive c2s nonce: %w", err)
	}
	s2cKey, err := deriveObfsBytes(globalKey[:], sessionNonce[:], "pnet-obfs-s2c-key", len(writeKey))
	if err != nil {
		return readKey, readNonce, writeKey, writeNonce, fmt.Errorf("derive s2c key: %w", err)
	}
	s2cNonce, err := deriveObfsBytes(globalKey[:], sessionNonce[:], "pnet-obfs-s2c-nonce", len(writeNonce))
	if err != nil {
		return readKey, readNonce, writeKey, writeNonce, fmt.Errorf("derive s2c nonce: %w", err)
	}

	copy(readKey[:], c2sKey)
	copy(readNonce[:], c2sNonce)
	copy(writeKey[:], s2cKey)
	copy(writeNonce[:], s2cNonce)
	if isClient {
		copy(writeKey[:], c2sKey)
		copy(writeNonce[:], c2sNonce)
		copy(readKey[:], s2cKey)
		copy(readNonce[:], s2cNonce)
	}
	return readKey, readNonce, writeKey, writeNonce, nil
}

func deriveObfsBytes(secret, salt []byte, info string, n int) ([]byte, error) {
	r := hkdf.New(sha256.New, secret, salt, []byte(info))
	out := make([]byte, n)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

func randomObfsPaddingProfile() obfsPaddingProfile {
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return obfsPaddingProfile{startupFrames: 4, startupMin: 192, startupMax: 640, normalMin: 0, normalMax: 96}
	}
	switch int(b[0] % 3) {
	case 0:
		return obfsPaddingProfile{startupFrames: 4, startupMin: 192, startupMax: 512, normalMin: 0, normalMax: 8}
	case 1:
		return obfsPaddingProfile{startupFrames: 4, startupMin: 256, startupMax: 768, normalMin: 0, normalMax: 8}
	default:
		return obfsPaddingProfile{startupFrames: 4, startupMin: 320, startupMax: 1024, normalMin: 0, normalMax: 8}
	}
}

func (c *obfsConn) nextPaddingLen(payloadLen int) (int, error) {
	minPad := c.profile.normalMin
	maxPad := c.profile.normalMax
	if c.frameSeq < c.profile.startupFrames {
		minPad = c.profile.startupMin
		maxPad = c.profile.startupMax
	}
	if maxPad < minPad {
		maxPad = minPad
	}
	if minPad < 0 {
		minPad = 0
	}
	if maxPad < 0 {
		maxPad = 0
	}
	rangePad := maxPad - minPad
	var extra int
	if rangePad > 0 {
		var rb [2]byte
		if _, err := rand.Read(rb[:]); err != nil {
			return 0, fmt.Errorf("obfs write: random padding range: %w", err)
		}
		extra = int(binary.LittleEndian.Uint16(rb[:]) % uint16(rangePad+1))
	}
	padLen := minPad + extra
	if payloadLen+padLen > obfsMaxRecordLen {
		padLen = obfsMaxRecordLen - payloadLen
		if padLen < 0 {
			padLen = 0
		}
	}
	return padLen, nil
}

var _ net.Conn = (*obfsConn)(nil)
