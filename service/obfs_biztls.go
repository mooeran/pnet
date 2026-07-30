package service

import (
	"context"
	"net"

	"pnet/security/biztls"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
)

// obfsBiztls wraps biztls.Transport and applies connection-scoped obfuscation
// to the raw net.Conn BEFORE the TLS handshake. TCP/WS connections exchange a
// session nonce, derive directional ChaCha20 streams, and then transport
// encrypted records with random padding underneath normal biztls mTLS.
//
// QUIC connections use a separate security path (bizidentity) and are NOT
// routed through this transport, so they are completely unaffected.
type obfsBiztls struct {
	inner *biztls.Transport
	key   [32]byte
}

func newObfsBiztls(inner *biztls.Transport, key [32]byte) *obfsBiztls {
	return &obfsBiztls{inner: inner, key: key}
}

func (t *obfsBiztls) ID() protocol.ID {
	return t.inner.ID()
}

func (t *obfsBiztls) SecureInbound(ctx context.Context, insecure net.Conn, expected libp2ppeer.ID) (sec.SecureConn, error) {
	return t.inner.SecureInbound(ctx, newObfsConn(insecure, t.key, false), expected)
}

func (t *obfsBiztls) SecureOutbound(ctx context.Context, insecure net.Conn, p libp2ppeer.ID) (sec.SecureConn, error) {
	return t.inner.SecureOutbound(ctx, newObfsConn(insecure, t.key, true), p)
}

var _ biztls.SecureTransport = (*obfsBiztls)(nil)
var _ sec.SecureTransport = (*obfsBiztls)(nil)
