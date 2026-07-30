package vpn

import (
	"bufio"
	"fmt"
	"net"
	"testing"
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
