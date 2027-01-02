// Package p2pstream centralizes the connection selection and session evidence
// shared by tunnels and VPN sessions.
package p2pstream

import (
	"context"
	"errors"
	"fmt"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"

	"pnet/pki"
)

// ErrFallback marks a withdrawal before any application request was sent.
// An ordinary-open error after withdrawal retains this marker so callers
// cannot retry the ordinary request as a resource recovery attempt.
var ErrFallback = errors.New("preferred stream unavailable before request")

type ordinaryError struct{ error }

func (e ordinaryError) Unwrap() error        { return e.error }
func (e ordinaryError) Is(target error) bool { return target == ErrFallback }

type BusinessHost interface {
	OpenPreferred(context.Context, peer.ID, string, protocol.ID) (network.Stream, error)
	StreamIdentity(network.Stream) (pki.Identity, bool)
	BusinessEstablished(network.Stream) func()
}

// Open selects the connection before any application request is written.
func Open(ctx context.Context, h host.Host, target peer.AddrInfo, name string, id protocol.ID) (network.Stream, error) {
	fallback := false
	if managed, ok := h.(BusinessHost); ok {
		stream, err := managed.OpenPreferred(ctx, target.ID, name, id)
		fallback = errors.Is(err, ErrFallback)
		if !fallback && (stream != nil || err != nil) {
			return stream, err
		}
	}
	if err := h.Connect(ctx, target); err != nil {
		err = fmt.Errorf("connect %s: %w", target.ID, err)
		if fallback {
			return nil, ordinaryError{err}
		}
		return nil, err
	}
	stream, err := h.NewStream(ctx, target.ID, id)
	if fallback && err != nil {
		return nil, ordinaryError{err}
	}
	return stream, err
}

func Identity(h host.Host, s network.Stream, fallback func(peer.ID) (pki.Identity, bool)) (pki.Identity, bool) {
	if managed, ok := h.(BusinessHost); ok {
		return managed.StreamIdentity(s)
	}
	return fallback(s.Conn().RemotePeer())
}

func Established(h host.Host, s network.Stream) func() {
	if managed, ok := h.(BusinessHost); ok {
		return managed.BusinessEstablished(s)
	}
	return func() {}
}
