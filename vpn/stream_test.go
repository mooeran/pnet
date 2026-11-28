package vpn

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"testing"

	"pnet/pki"

	"github.com/libp2p/go-libp2p/core/network"
)

func TestVPNHandshakeAndFrameRoundtrip(t *testing.T) {
	clientConn, gatewayConn := net.Pipe()
	defer clientConn.Close()
	defer gatewayConn.Close()

	clientDone := make(chan error, 1)
	go func() {
		streamReader := bufio.NewReader(clientConn)
		if err := writeJSONLine(clientConn, ConnectRequest{ClientAddr: "10.88.0.2/32"}); err != nil {
			clientDone <- err
			return
		}
		var resp ConnectResponse
		if err := readJSONLine(streamReader, &resp); err != nil {
			clientDone <- err
			return
		}
		if !resp.OK {
			clientDone <- fmt.Errorf("gateway refused handshake")
			return
		}
		pkt := make([]byte, 20)
		copy(pkt[12:16], net.IPv4(10, 88, 0, 2).To4())
		copy(pkt[16:20], net.IPv4(10, 88, 0, 1).To4())
		if err := writeFrame(clientConn, pkt); err != nil {
			clientDone <- err
			return
		}
		reply, err := readFrame(streamReader, nil)
		if err != nil {
			clientDone <- err
			return
		}
		if len(reply) != len(pkt) {
			clientDone <- fmt.Errorf("reply length %d", len(reply))
			return
		}
		clientDone <- nil
	}()

	streamReader := bufio.NewReader(gatewayConn)
	var req ConnectRequest
	if err := readJSONLine(streamReader, &req); err != nil {
		t.Fatalf("gateway read req: %v", err)
	}
	_, clientNet, err := net.ParseCIDR(req.ClientAddr)
	if err != nil {
		t.Fatalf("parse client addr: %v", err)
	}
	if err := writeJSONLine(gatewayConn, ConnectResponse{OK: true, ServerAddr: "10.88.0.1/24"}); err != nil {
		t.Fatalf("gateway write resp: %v", err)
	}
	pkt, err := readFrame(streamReader, nil)
	if err != nil {
		t.Fatalf("gateway read frame: %v", err)
	}
	if !packetFromClient(pkt, clientNet) {
		t.Fatalf("unexpected packet src %s", packetSrcIPv4(pkt))
	}
	if err := writeFrame(gatewayConn, pkt); err != nil {
		t.Fatalf("gateway echo frame: %v", err)
	}
	if err := <-clientDone; err != nil {
		t.Fatalf("client side: %v", err)
	}
}

type stubResetStream struct {
	network.Stream
	reset atomic.Bool
}

func (s *stubResetStream) Reset() error {
	s.reset.Store(true)
	return nil
}

func TestGatewayHubEnforceAuthorizerResetsRevokedSession(t *testing.T) {
	var allow atomic.Bool
	allow.Store(true)
	hub := newGatewayHub(nil, func(id pki.Identity) error {
		if allow.Load() && id.PeerName == "client-a" {
			return nil
		}
		return errors.New("revoked by acl")
	})
	stA := &stubResetStream{}
	stB := &stubResetStream{}
	if err := hub.register("10.88.0.2", &session{peerID: "peer-a", identity: pki.Identity{PeerName: "client-a"}, stream: stA}); err != nil {
		t.Fatal(err)
	}
	if err := hub.register("10.88.0.3", &session{peerID: "peer-b", identity: pki.Identity{PeerName: "client-b"}, stream: stB}); err != nil {
		t.Fatal(err)
	}

	hub.enforceAuthorizer()
	if stA.reset.Load() {
		t.Fatal("authorized session client-a should not be reset")
	}
	if !stB.reset.Load() {
		t.Fatal("unauthorized session client-b should be reset")
	}

	allow.Store(false)
	hub.enforceAuthorizer()
	if !stA.reset.Load() {
		t.Fatal("revoked session client-a should be reset after ACL change")
	}
}
