package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"time"

	"pnet/config"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/protocol/identify"
	ma "github.com/multiformats/go-multiaddr"
	mss "github.com/multiformats/go-multistream"
)

func (r *nodeRuntime) startConnectionDiagnostics(ctx context.Context) {
	if r.diagnostics == nil {
		r.diagnostics = newConnectionDiagnostics()
	}
	ctx, cancel := context.WithCancel(ctx)
	d := r.diagnostics
	r.host.SetStreamHandler(pathInfoProtocolID, r.handlePathInfoStream)
	enabled := r.cfg.P2P.ConnectionDiagnosticsEnabled()
	if enabled {
		r.host.SetStreamHandler(connPairProtocolID, r.handleConnPairStream)
	}

	net := r.host.Network()
	if lifetime, ok := net.(interface{ Done() <-chan struct{} }); ok {
		go func() {
			select {
			case <-lifetime.Done():
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	var stopObserver func()
	if observer, ok := net.(interface {
		SetPathDialObserverWithRound(func(uint64, peer.ID, ma.Multiaddr, string, network.Conn))
	}); ok {
		observer.SetPathDialObserverWithRound(d.noteDialWithRound)
		stopObserver = func() { observer.SetPathDialObserverWithRound(nil) }
	} else if observer, ok := net.(interface {
		SetPathDialObserver(func(peer.ID, ma.Multiaddr, string, network.Conn))
	}); ok {
		observer.SetPathDialObserver(d.noteDial)
		stopObserver = func() { observer.SetPathDialObserver(nil) }
	}
	notify := &network.NotifyBundle{
		ConnectedF: func(_ network.Network, c network.Conn) {
			select {
			case <-ctx.Done():
			case d.queue <- c:
			default:
				if enabled {
					d.observePairSupport(c, "queue_full")
				}
			}
		},
		DisconnectedF: func(_ network.Network, c network.Conn) { d.forget(c) },
	}
	net.Notify(notify)
	for range connPairConcurrency {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case c := <-d.queue:
					if !c.IsClosed() && (stopObserver == nil || c.Stat().Direction == network.DirInbound) {
						d.noteDial(c.RemotePeer(), c.RemoteMultiaddr(), "connected", c)
					}
					if enabled && !c.IsClosed() {
						if c.LocalPeer() < c.RemotePeer() {
							if d.startPair(c, false) {
								d.endPair(c, r.initiateConnPair(ctx, c))
							}
						} else {
							r.observeConnPairSupport(ctx, c)
						}
					}
				}
			}
		}()
	}
	for _, c := range net.Conns() {
		notify.Connected(net, c)
	}
	go func() {
		defer cancel()
		defer net.StopNotify(notify)
		if stopObserver != nil {
			defer stopObserver()
		}
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				d.sweepClosed()
			}
		}
	}()
}

func (r *nodeRuntime) initiateConnPair(parent context.Context, c network.Conn) string {
	d := r.diagnostics
	ctx, cancel := context.WithTimeout(parent, connPairTimeout)
	defer cancel()
	if c.IsClosed() {
		return "closed"
	}
	if status := r.connPairSupport(ctx, c); status != "" {
		return status
	}
	if _, _, err := r.verifyConnectedPeerIdentity(c, c.RemotePeer()); err != nil {
		return "identity_failed"
	}
	select {
	case d.slots <- struct{}{}:
		defer func() { <-d.slots }()
	case <-ctx.Done():
		return "timeout"
	}

	stream, err := openDiagnosticStream(ctx, c, connPairProtocolID)
	if err != nil {
		return diagnosticsErrorStatus(ctx, err)
	}
	complete := false
	defer func() {
		if complete {
			_ = stream.Close()
		} else {
			_ = stream.Reset()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = stream.Reset() })
	defer stop()

	var nonce [connPairNonceSize]byte
	_, _ = rand.Read(nonce[:])
	if _, err := stream.Write(nonce[:]); err != nil {
		return diagnosticsErrorStatus(ctx, err)
	}
	if err := stream.CloseWrite(); err != nil {
		return diagnosticsErrorStatus(ctx, err)
	}
	reply, err := io.ReadAll(io.LimitReader(stream, 2*connPairNonceSize+1))
	if err != nil {
		return diagnosticsErrorStatus(ctx, err)
	}
	if len(reply) != 2*connPairNonceSize || !bytes.Equal(reply[:connPairNonceSize], nonce[:]) {
		return "unpaired"
	}
	if ctx.Err() != nil || !d.bind(c, hex.EncodeToString(reply)) {
		return "unpaired"
	}
	complete = true
	return "paired"
}

func (r *nodeRuntime) observeConnPairSupport(ctx context.Context, c network.Conn) {
	ctx, cancel := context.WithTimeout(ctx, connPairTimeout)
	defer cancel()
	if r.connPairSupport(ctx, c) == "unsupported" {
		r.diagnostics.observePairSupport(c, "unsupported")
	}
}

func (r *nodeRuntime) connPairSupport(ctx context.Context, c network.Conn) string {
	h, ok := r.host.(interface{ IDService() identify.IDService })
	if !ok {
		return ""
	}
	select {
	case <-h.IDService().IdentifyWait(c):
	case <-ctx.Done():
		return "timeout"
	}
	protocols, err := r.host.Peerstore().GetProtocols(c.RemotePeer())
	if err == nil && len(protocols) != 0 && !slices.Contains(protocols, protocol.ID(connPairProtocolID)) {
		return "unsupported"
	}
	return ""
}

func (r *nodeRuntime) handleConnPairStream(stream network.Stream) {
	d := r.diagnostics
	c := stream.Conn()
	if c.RemotePeer() >= c.LocalPeer() {
		_ = stream.Reset()
		return
	}
	select {
	case d.slots <- struct{}{}:
		defer func() { <-d.slots }()
	default:
		_ = stream.ResetWithError(network.StreamResourceLimitExceeded)
		return
	}
	if err := stream.SetDeadline(time.Now().Add(connPairTimeout)); err != nil {
		_ = stream.Reset()
		return
	}
	if !d.startPair(c, true) {
		_ = stream.Reset()
		return
	}
	verified, _, err := r.verifyConnectedPeerIdentity(c, c.RemotePeer())
	if err != nil || r.authorizeInboundCapability(verified.Identity, config.ACLCapControl) != nil {
		d.endPair(c, "denied")
		_ = stream.ResetWithError(network.StreamGated)
		return
	}
	defer d.endPair(c, "unpaired")
	request, err := io.ReadAll(io.LimitReader(stream, connPairNonceSize+1))
	if err != nil || len(request) != connPairNonceSize {
		_ = stream.Reset()
		return
	}

	var pair [2 * connPairNonceSize]byte
	copy(pair[:], request)
	_, _ = rand.Read(pair[connPairNonceSize:])
	if !d.bind(c, hex.EncodeToString(pair[:])) {
		_ = stream.Reset()
		return
	}
	if _, err := stream.Write(pair[:]); err != nil {
		_ = stream.Reset()
		return
	}
	_ = stream.Close()
}

func openDiagnosticStream(ctx context.Context, c network.Conn, proto protocol.ID) (network.Stream, error) {
	if c.Stat().Limited {
		ctx = network.WithAllowLimitedConn(ctx, "connection diagnostics")
	}
	stream, err := c.NewStream(ctx)
	if err != nil {
		return nil, err
	}
	if stream.Conn() != c {
		_ = stream.Reset()
		return nil, fmt.Errorf("diagnostic stream opened on a different connection")
	}
	return negotiateDiagnosticStream(ctx, stream, proto)
}

func negotiateDiagnosticStream(ctx context.Context, stream network.Stream, proto protocol.ID) (network.Stream, error) {
	stop := context.AfterFunc(ctx, func() { _ = stream.Reset() })
	defer stop()
	ok := false
	defer func() {
		if !ok {
			_ = stream.Reset()
		}
	}()
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if err := stream.SetProtocol(proto); err != nil {
		return nil, err
	}
	if err := mss.SelectProtoOrFail(proto, stream); err != nil {
		return nil, err
	}
	ok = true
	return stream, nil
}
