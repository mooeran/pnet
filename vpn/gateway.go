package vpn

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"pnet/config"
	"pnet/internal/p2pstream"
	"pnet/pki"

	libp2phost "github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	log "github.com/sirupsen/logrus"
)

type session struct {
	peerID   libp2ppeer.ID
	identity pki.Identity
	stream   network.Stream
	client   *net.IPNet
}

type gatewayHub struct {
	mu         sync.RWMutex
	sessions   map[string]*session // client IP string -> session
	tun        *tunDevice
	authorizer func(pki.Identity) error
	closed     atomic.Bool
	stop       func()
}

func newGatewayHub(tun *tunDevice, authorizer func(pki.Identity) error) *gatewayHub {
	return &gatewayHub{
		sessions:   make(map[string]*session),
		tun:        tun,
		authorizer: authorizer,
	}
}

func (h *gatewayHub) enforceAuthorizer() {
	if h == nil || h.authorizer == nil {
		return
	}
	h.mu.RLock()
	snapshot := make([]*session, 0, len(h.sessions))
	for _, sess := range h.sessions {
		snapshot = append(snapshot, sess)
	}
	h.mu.RUnlock()

	for _, sess := range snapshot {
		if err := h.authorizer(sess.identity); err != nil {
			log.WithError(err).WithFields(log.Fields{
				"peername": sess.identity.PeerName,
				"peerid":   sess.peerID,
			}).Warn("vpn gateway closing active session due to acl")
			_ = sess.stream.Reset()
		}
	}
}

func (h *gatewayHub) register(clientIP string, sess *session) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.sessions[clientIP]; exists {
		return fmt.Errorf("client IP %s already registered", clientIP)
	}
	h.sessions[clientIP] = sess
	return nil
}

func (h *gatewayHub) unregister(clientIP string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.sessions, clientIP)
}

func (h *gatewayHub) deliverToClient(pkt []byte) bool {
	if len(pkt) < 20 {
		return false
	}
	dest := net.IP(pkt[16:20]) // IPv4 only for MVP
	if dest.To4() == nil {
		return false
	}
	dest = dest.To4()
	h.mu.RLock()
	sess, ok := h.sessions[dest.String()]
	h.mu.RUnlock()
	if !ok {
		return false
	}
	if err := writeFrame(sess.stream, pkt); err != nil {
		log.WithError(err).WithField("client", dest).Debug("vpn gateway write to client failed")
		return false
	}
	return true
}

func (h *gatewayHub) runTUNReader(ctx context.Context) {
	buf := make([]byte, maxFrameSize)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if h.closed.Load() {
			return
		}
		pkt, err := h.tun.ReadPacket()
		if err != nil {
			if h.closed.Load() {
				return
			}
			log.WithError(err).Debug("vpn gateway tun read")
			return
		}
		if !h.deliverToClient(pkt) {
			log.WithFields(log.Fields{"dest": packetDestIPv4(pkt)}).Trace("vpn gateway tun packet not delivered to client")
		}
		_ = buf
	}
}

func packetDestIPv4(pkt []byte) string {
	if len(pkt) < 20 {
		return ""
	}
	return net.IP(pkt[16:20]).To4().String()
}

func runGatewayStream(ctx context.Context, host libp2phost.Host, hub *gatewayHub, stream network.Stream, cfg config.VpnConfig, peerIdentity func(libp2ppeer.ID) (pki.Identity, bool), authorizer func(pki.Identity) error) {
	defer stream.Close()
	stop := context.AfterFunc(ctx, func() { _ = stream.Reset() })
	defer stop()
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	remote := stream.Conn().RemotePeer()
	identity, ok := p2pstream.Identity(host, stream, peerIdentity)
	if !ok {
		writeConnectResponse(stream, ConnectResponse{OK: false, Error: "peer identity not verified"})
		return
	}
	if authorizer != nil {
		if err := authorizer(identity); err != nil {
			writeConnectResponse(stream, ConnectResponse{OK: false, Error: err.Error()})
			return
		}
	}
	if !gatewayAllowsPeer(cfg, identity.PeerName) {
		writeConnectResponse(stream, ConnectResponse{OK: false, Error: "peer not allowed"})
		return
	}
	streamReader := bufio.NewReader(stream)
	var req ConnectRequest
	if err := readJSONLine(streamReader, &req); err != nil {
		writeConnectResponse(stream, ConnectResponse{OK: false, Error: "decode request"})
		return
	}
	_, clientNet, err := net.ParseCIDR(req.ClientAddr)
	if err != nil {
		writeConnectResponse(stream, ConnectResponse{OK: false, Error: "invalid client_addr"})
		return
	}
	clientKey := clientNet.IP.String()
	if err := hub.register(clientKey, &session{peerID: remote, identity: identity, stream: stream, client: clientNet}); err != nil {
		writeConnectResponse(stream, ConnectResponse{OK: false, Error: err.Error()})
		return
	}
	defer hub.unregister(clientKey)
	if authorizer != nil {
		if err := authorizer(identity); err != nil {
			writeConnectResponse(stream, ConnectResponse{OK: false, Error: err.Error()})
			return
		}
	}

	mtu, _ := hub.tun.MTU()
	resp := ConnectResponse{OK: true, ServerAddr: cfg.Address, MTU: mtu}
	if err := writeJSONLine(stream, resp); err != nil {
		return
	}
	_ = stream.SetDeadline(time.Time{})
	done := p2pstream.Established(host, stream)
	defer done()
	log.WithFields(log.Fields{
		"peername": identity.PeerName,
		"client":   clientKey,
	}).Debug("vpn client session started")

	streamToTUN(ctx, hub.tun, streamReader, clientNet)
}

func gatewayAllowsPeer(cfg config.VpnConfig, peerName string) bool {
	if len(cfg.AllowedPeerNames) == 0 {
		return true
	}
	for _, allowed := range cfg.AllowedPeerNames {
		if allowed == peerName {
			return true
		}
	}
	return false
}

func writeConnectResponse(w io.Writer, resp ConnectResponse) error {
	return json.NewEncoder(w).Encode(resp)
}

func streamToTUN(ctx context.Context, dev *tunDevice, r io.Reader, clientNet *net.IPNet) {
	buf := make([]byte, maxFrameSize)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		pkt, err := readFrame(r, buf)
		if err != nil {
			return
		}
		if !packetFromClient(pkt, clientNet) {
			log.WithField("src", packetSrcIPv4(pkt)).Debug("vpn drop packet with unexpected source")
			continue
		}
		if err := dev.WritePacket(pkt); err != nil {
			return
		}
	}
}

func packetSrcIPv4(pkt []byte) string {
	if len(pkt) < 20 {
		return ""
	}
	return net.IP(pkt[12:16]).To4().String()
}

func packetFromClient(pkt []byte, clientNet *net.IPNet) bool {
	if clientNet == nil || len(pkt) < 20 {
		return false
	}
	src := net.IP(pkt[12:16]).To4()
	if src == nil {
		return false
	}
	return clientNet.Contains(src)
}

func startGateway(ctx context.Context, host libp2phost.Host, cfg config.VpnConfig, peerIdentity func(libp2ppeer.ID) (pki.Identity, bool), authorizer func(pki.Identity) error) (*gatewayHub, error) {
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = 1420
	}
	iface := cfg.Interface
	if iface == "" {
		iface = "pnet-vpn"
	}
	dev, err := openTUN(iface, mtu)
	if err != nil {
		return nil, err
	}
	name, _ := dev.Name()
	addr := cfg.Address
	if addr == "" && cfg.Network != "" {
		_, n, err := net.ParseCIDR(cfg.Network)
		if err == nil && len(n.IP) > 0 {
			gw := make(net.IP, len(n.IP))
			copy(gw, n.IP)
			gw[len(gw)-1] |= 1
			ones, _ := n.Mask.Size()
			addr = fmt.Sprintf("%s/%d", gw.String(), ones)
		}
	}
	if addr != "" {
		if _, err := setupTUNRouting(name, addr, []string{cfg.Network}, nil, nil); err != nil {
			dev.Close()
			return nil, err
		}
	}
	if cfg.NAT {
		if err := EnableGatewayNAT(name); err != nil {
			log.WithError(err).Warn("vpn gateway NAT setup failed")
		}
	}
	hub := newGatewayHub(dev, authorizer)
	go hub.runTUNReader(ctx)

	hubCtx, cancel := context.WithCancel(ctx)
	hub.stop = func() {
		host.RemoveStreamHandler(ProtocolID)
		cancel()
	}
	host.SetStreamHandler(ProtocolID, func(stream network.Stream) {
		runGatewayStream(hubCtx, host, hub, stream, cfg, peerIdentity, authorizer)
	})
	log.WithField("interface", name).Info("vpn gateway started")
	log.WithFields(log.Fields{"interface": name, "address": addr}).Debug("vpn gateway topology configured")
	return hub, nil
}
