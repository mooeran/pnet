package service

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestSOCKS5ViaVirtualFtunPreservesResponseAfterClientHalfClose(t *testing.T) {
	restore := setProxyIdleTestState(0, 0)
	defer restore()

	response := bytes.Repeat([]byte("response-after-half-close-"), 4096)
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	targetDone := make(chan error, 1)
	go func() {
		conn, acceptErr := target.Accept()
		if acceptErr != nil {
			targetDone <- acceptErr
			return
		}
		defer conn.Close()
		request, readErr := io.ReadAll(conn)
		if readErr != nil {
			targetDone <- readErr
			return
		}
		if string(request) != "request" {
			targetDone <- fmt.Errorf("unexpected payload %q", request)
			return
		}
		_, writeErr := conn.Write(response)
		targetDone <- writeErr
	}()

	mgr := NewVirtSrvMgr(context.Background())
	t.Cleanup(func() { _ = mgr.Close() })
	virtualListener, err := mgr.Listen("@test-socks5-half-close")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = virtualListener.Close() })
	virtualClient, err := mgr.Dial("@test-socks5-half-close")
	if err != nil {
		t.Fatal(err)
	}
	virtualServer, err := virtualListener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go handleSOCKS5(context.Background(), virtualServer, nil)

	client, ftunConn := tcpConnPair(t)
	t.Cleanup(func() { _ = client.Close() })
	go proxyBidirectionalCopy(ftunConn, virtualClient)

	if _, err := client.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(client, method); err != nil || !bytes.Equal(method, []byte{0x05, 0x00}) {
		t.Fatalf("SOCKS5 method reply=%v err=%v", method, err)
	}
	host, portText, err := net.SplitHostPort(target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := net.LookupPort("tcp", portText)
	if err != nil {
		t.Fatal(err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, net.ParseIP(host).To4()...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	req = append(req, portBytes[:]...)
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(client, reply); err != nil || reply[1] != socks5ReplyOK {
		t.Fatalf("SOCKS5 CONNECT reply=%v err=%v", reply, err)
	}
	if _, err := client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("read response: got=%d want=%d err=%v", len(got), len(response), err)
	}
	if !bytes.Equal(got, response) {
		t.Fatalf("response truncated after half-close: got=%d want=%d", len(got), len(response))
	}
	if err := <-targetDone; err != nil {
		t.Fatal(err)
	}
}

func TestSOCKS5UDPAssociateForwardsDatagrams(t *testing.T) {
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	targetAddr := target.LocalAddr().(*net.UDPAddr)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	serverCtx, cancelServer := context.WithCancel(context.Background())
	t.Cleanup(cancelServer)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			handleSOCKS5(serverCtx, conn, nil)
		}
	}()

	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if _, err := client.Write([]byte{socks5Version, 0x01, socks5NoAuth}); err != nil {
		t.Fatal(err)
	}
	methodReply := make([]byte, 2)
	if _, err := io.ReadFull(client, methodReply); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(methodReply, []byte{socks5Version, socks5NoAuth}) {
		t.Fatalf("method reply = %v", methodReply)
	}

	associateRequest := []byte{socks5Version, socks5CmdUDP, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := client.Write(associateRequest); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != socks5ReplyOK || reply[3] != socks5AtypIPv4 {
		t.Fatalf("UDP associate reply = %v", reply)
	}
	relayAddr := &net.UDPAddr{
		IP:   net.IPv4(reply[4], reply[5], reply[6], reply[7]),
		Port: int(binary.BigEndian.Uint16(reply[8:10])),
	}

	udpClient, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpClient.Close() })
	makeUDPRequest := func(payload []byte) []byte {
		request := []byte{0, 0, 0, socks5AtypIPv4}
		request = append(request, targetAddr.IP.To4()...)
		var portBuf [2]byte
		binary.BigEndian.PutUint16(portBuf[:], uint16(targetAddr.Port))
		request = append(request, portBuf[:]...)
		return append(request, payload...)
	}
	payload := []byte("udp-request")
	udpRequest := makeUDPRequest(payload)
	if _, err := udpClient.WriteToUDP(udpRequest, relayAddr); err != nil {
		t.Fatal(err)
	}

	if err := target.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	targetBuffer := make([]byte, 1024)
	n, source, err := target.ReadFromUDP(targetBuffer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(targetBuffer[:n], payload) {
		t.Fatalf("target payload = %q, want %q", targetBuffer[:n], payload)
	}
	responsePayload := []byte("udp-response")
	if _, err := target.WriteToUDP(responsePayload, source); err != nil {
		t.Fatal(err)
	}

	if err := udpClient.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	responseBuffer := make([]byte, socks5UDPMaxDatagramSize)
	n, _, err = udpClient.ReadFromUDP(responseBuffer)
	if err != nil {
		t.Fatal(err)
	}
	responseRequest, responseData, err := parseSOCKS5UDPRequest(responseBuffer[:n])
	if err != nil {
		t.Fatal(err)
	}
	if responseRequest.address.atyp != socks5AtypIPv4 || responseRequest.address.port != uint16(targetAddr.Port) {
		t.Fatalf("response source address = %+v, want %s", responseRequest.address, targetAddr)
	}
	if !bytes.Equal(responseData, responsePayload) {
		t.Fatalf("response payload = %q, want %q", responseData, responsePayload)
	}

	attacker, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = attacker.Close() })
	if _, err := attacker.WriteToUDP(makeUDPRequest([]byte("hijack-attempt")), relayAddr); err != nil {
		t.Fatal(err)
	}

	secondPayload := []byte("udp-request-2")
	if _, err := udpClient.WriteToUDP(makeUDPRequest(secondPayload), relayAddr); err != nil {
		t.Fatal(err)
	}
	if err := target.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, source, err = target.ReadFromUDP(targetBuffer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(targetBuffer[:n], secondPayload) {
		t.Fatalf("target payload after hijack attempt = %q, want %q", targetBuffer[:n], secondPayload)
	}
	secondResponse := []byte("udp-response-2")
	if _, err := target.WriteToUDP(secondResponse, source); err != nil {
		t.Fatal(err)
	}
	if err := udpClient.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, _, err = udpClient.ReadFromUDP(responseBuffer)
	if err != nil {
		t.Fatal(err)
	}
	_, responseData, err = parseSOCKS5UDPRequest(responseBuffer[:n])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(responseData, secondResponse) {
		t.Fatalf("response payload after hijack attempt = %q, want %q", responseData, secondResponse)
	}

	cancelServer()
	if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var controlByte [1]byte
	if _, err := client.Read(controlByte[:]); err == nil {
		t.Fatal("SOCKS5 control connection remained open after context cancellation")
	}
}

func TestSOCKS5UDPTargetTrackingIsBounded(t *testing.T) {
	targetAddrs := make(map[string]struct{})
	first := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 10000}
	if !trackSOCKS5UDPTarget(targetAddrs, first) {
		t.Fatal("failed to track first UDP target")
	}
	for i := 1; i < socks5UDPMaxTrackedTargets+32; i++ {
		target := &net.UDPAddr{
			IP:   net.IPv4(198, 18, byte(i/256), byte(i%256)),
			Port: 10000 + i,
		}
		tracked := trackSOCKS5UDPTarget(targetAddrs, target)
		if i < socks5UDPMaxTrackedTargets && !tracked {
			t.Fatalf("target %d was rejected before the tracking limit", i)
		}
		if i >= socks5UDPMaxTrackedTargets && tracked {
			t.Fatalf("target %d was tracked after the tracking limit", i)
		}
	}
	if got := len(targetAddrs); got != socks5UDPMaxTrackedTargets {
		t.Fatalf("tracked target count = %d, want %d", got, socks5UDPMaxTrackedTargets)
	}
	if !trackSOCKS5UDPTarget(targetAddrs, first) {
		t.Fatal("existing UDP target was evicted at the tracking limit")
	}
}

func TestSOCKS5UDPClientConstraintUsesDeclaredEndpoint(t *testing.T) {
	constraint, err := newSOCKS5UDPClientConstraint(context.Background(), socks5Address{
		atyp: socks5AtypIPv4,
		host: "127.0.0.1",
		port: 42000,
	})
	if err != nil {
		t.Fatal(err)
	}
	controlIP := net.IPv4(127, 0, 0, 1)
	declared := &net.UDPAddr{IP: controlIP, Port: 42000, Zone: "lo"}
	if !socks5UDPIsClientPacket(declared, controlIP, nil, constraint) {
		t.Fatal("declared UDP client endpoint was rejected")
	}
	if socks5UDPIsClientPacket(&net.UDPAddr{IP: controlIP, Port: 42001, Zone: "lo"}, controlIP, nil, constraint) {
		t.Fatal("different UDP source port matched declared endpoint")
	}
	if socks5UDPIsClientPacket(&net.UDPAddr{IP: controlIP, Port: 42000, Zone: "other"}, controlIP, declared, constraint) {
		t.Fatal("different UDP source zone matched fixed endpoint")
	}
}
