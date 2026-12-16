package service

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"pnet/config"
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
	go handleSOCKS5(context.Background(), virtualServer, nil, socks5Auth{}, socks5Upstream{})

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
			handleSOCKS5(serverCtx, conn, nil, socks5Auth{}, socks5Upstream{})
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

func TestSOCKS5FramedUDPFailedSendsDoNotFillTargetSet(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	targets := newUDPTargetSet()
	for i := 1; i <= socks5UDPMaxTrackedTargets; i++ {
		target := &net.UDPAddr{IP: net.IPv6loopback, Port: i}
		if targets.send(conn, target, []byte("failed")) || targets.has(target) {
			t.Fatalf("IPv6 target %s was tracked after a failed IPv4 send", target)
		}
	}
	target := listenUDPEcho(t, "udp4", net.IPv4(127, 0, 0, 1))
	if !targets.send(conn, target, []byte("IPv4")) || !targets.has(target) {
		t.Fatal("successful IPv4 send was not tracked")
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

func TestSOCKS5UserPassAcceptsCredentialAndConnects(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	accepted := make(chan struct{}, 1)
	go func() {
		conn, acceptErr := target.Accept()
		if acceptErr != nil {
			return
		}
		conn.Close()
		accepted <- struct{}{}
	}()

	const password = " \t "
	client := dialSOCKS5Proxy(t, "alice", password)
	status := negotiateSOCKS5UserPass(t, client, "alice", password)
	if !bytes.Equal(status, []byte{socks5UserPassVersion, 0x00}) {
		t.Fatalf("auth status = %v", status)
	}
	host, portText, err := net.SplitHostPort(target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := net.LookupPort("tcp", portText)
	if err != nil {
		t.Fatal(err)
	}
	req := []byte{socks5Version, socks5CmdTCP, 0x00, socks5AtypIPv4}
	req = append(req, net.ParseIP(host).To4()...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	req = append(req, portBytes[:]...)
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(client, reply); err != nil || reply[1] != socks5ReplyOK {
		t.Fatalf("CONNECT reply=%v err=%v", reply, err)
	}
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("target did not accept the proxied connection")
	}
}

func TestSOCKS5UserPassRejectsBadCredential(t *testing.T) {
	for _, tc := range []struct{ name, username, password string }{
		{"wrong username", "bobby", "s3cret"},
		{"wrong password", "alice", "wrong!"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := dialSOCKS5Proxy(t, "alice", "s3cret")
			status := negotiateSOCKS5UserPass(t, client, tc.username, tc.password)
			if !bytes.Equal(status, []byte{socks5UserPassVersion, 0x01}) {
				t.Fatalf("auth status = %v", status)
			}
			var next [1]byte
			if _, err := client.Read(next[:]); err != io.EOF {
				t.Fatalf("read after failed authentication: %v, want EOF", err)
			}
		})
	}
}

func TestSOCKS5UserPassRejectsNoAuthMethod(t *testing.T) {
	client := dialSOCKS5Proxy(t, "alice", "s3cret")
	if _, err := client.Write([]byte{socks5Version, 0x01, socks5NoAuth}); err != nil {
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(client, method); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(method, []byte{socks5Version, socks5NoAcceptableMethods}) {
		t.Fatalf("method reply = %v", method)
	}
}

func TestSOCKS5WithoutCredentialRejectsUserPass(t *testing.T) {
	client := dialSOCKS5Proxy(t, "", "")
	if _, err := client.Write([]byte{socks5Version, 0x01, socks5UserPass}); err != nil {
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(client, method); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(method, []byte{socks5Version, socks5NoAcceptableMethods}) {
		t.Fatalf("method reply = %v", method)
	}
}

func dialSOCKS5Proxy(t *testing.T, username, password string) net.Conn {
	t.Helper()
	proxy, err := startSocksProxy(context.Background(), config.SocksProxyConfig{
		Enabled: true, Listen: "127.0.0.1:0", Username: username, Password: password,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.close)
	client, err := net.Dial("tcp", proxy.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return client
}

func TestSOCKS5UpstreamRelaysTCPAndUDP(t *testing.T) {
	echo := listenTCPEcho(t, "ping", "pong")
	useSOCKS5VirtualManager(t)

	exit, err := startSocksProxy(context.Background(), config.SocksProxyConfig{
		Enabled: true, Listen: "@socks5-exit", Username: "exit", Password: "exit-secret",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(exit.close)
	entry, err := startSocksProxy(context.Background(), config.SocksProxyConfig{
		Enabled: true, Listen: "127.0.0.1:0",
		Upstream: exit.ln.Addr().String(), UpstreamUsername: "exit", UpstreamPassword: "exit-secret",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(entry.close)

	client, err := net.Dial("tcp", entry.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte{socks5Version, 0x01, socks5NoAuth}); err != nil {
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(client, method); err != nil || !bytes.Equal(method, []byte{socks5Version, socks5NoAuth}) {
		t.Fatalf("method reply=%v err=%v", method, err)
	}
	if err := writeSOCKS5Connect(client, echo); err != nil {
		t.Fatal(err)
	}
	connectReply := make([]byte, 10)
	if _, err := io.ReadFull(client, connectReply); err != nil || connectReply[1] != socks5ReplyOK {
		t.Fatalf("CONNECT reply=%v err=%v", connectReply, err)
	}
	udpClientTCP, err := net.Dial("tcp", entry.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpClientTCP.Close() })
	if err := udpClientTCP.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := udpClientTCP.Write([]byte{socks5Version, 0x01, socks5NoAuth}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(udpClientTCP, method); err != nil {
		t.Fatal(err)
	}
	if _, err := udpClientTCP.Write([]byte{socks5Version, socks5CmdUDP, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	associate := make([]byte, 10)
	if _, err := io.ReadFull(udpClientTCP, associate); err != nil || associate[1] != socks5ReplyOK {
		t.Fatalf("UDP associate reply=%v err=%v", associate, err)
	}
	relayAddr := &net.UDPAddr{
		IP:   append(net.IP(nil), associate[4:8]...),
		Port: int(binary.BigEndian.Uint16(associate[8:10])),
	}
	udpClient, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpClient.Close() })
	for _, target := range []struct {
		network string
		ip      net.IP
	}{
		{"udp4", net.IPv4(127, 0, 0, 1)},
		{"udp6", net.IPv6loopback},
	} {
		t.Run(target.network, func(t *testing.T) {
			udpTarget := listenUDPEcho(t, target.network, target.ip)
			request, err := encodeSOCKS5UDPResponse(udpTarget, []byte("udp-over-tcp"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := udpClient.WriteToUDP(request, relayAddr); err != nil {
				t.Fatal(err)
			}
			if err := udpClient.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 128)
			n, _, err := udpClient.ReadFromUDP(buf)
			if err != nil {
				t.Fatal(err)
			}
			reply, payload, err := parseSOCKS5UDPRequest(buf[:n])
			if err != nil {
				t.Fatal(err)
			}
			if reply.address.hostPort() != udpTarget.String() || string(payload) != "udp-over-tcp" {
				t.Fatalf("UDP reply address=%s payload=%q", reply.address.hostPort(), payload)
			}
		})
	}

	entry.close()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "pong" {
		t.Fatalf("established TCP payload after listener shutdown = %q", got)
	}
}

func TestSOCKS5UpstreamListenerRejectsFramedUDP(t *testing.T) {
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	entry, err := startSocksProxy(t.Context(), config.SocksProxyConfig{
		Enabled: true, Listen: "127.0.0.1:0", Upstream: upstream.Addr().String(),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(entry.close)
	client := dialSOCKS5NoAuth(t, entry.ln.Addr().String())
	if err := writeFull(client, []byte{socks5Version, socks5CmdUDP, socks5UDPOverTCP, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	_, reply, err := readSOCKS5Reply(client)
	if err != nil || reply != socks5ReplyCommandNotSupported {
		t.Fatalf("framed UDP reply=%d err=%v, want command not supported", reply, err)
	}
}

func TestSOCKS5UpstreamSetupCanceledOnShutdownOrReload(t *testing.T) {
	for _, cmd := range []struct {
		name string
		code byte
	}{
		{"TCP", socks5CmdTCP},
		{"UDP", socks5CmdUDP},
	} {
		for _, stage := range []string{"method", "auth", "command"} {
			t.Run(cmd.name+"/"+stage, func(t *testing.T) {
				listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				if err := listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				cfg := config.SocksProxyConfig{
					Enabled: true, Listen: "127.0.0.1:0", Upstream: listener.Addr().String(),
				}
				if stage == "auth" {
					cfg.UpstreamUsername, cfg.UpstreamPassword = "user", "secret"
				}
				manager := newProxyManager(t.Context(), nil, "")
				proxyCfg := &config.Config{Socks5: cfg}
				if err := manager.Update(proxyCfg); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(manager.Close)
				client := dialSOCKS5NoAuth(t, manager.socks[0].ln.Addr().String())
				port := byte(0)
				if cmd.code == socks5CmdTCP {
					port = 80
				}
				if err := writeFull(client, []byte{socks5Version, cmd.code, 0, socks5AtypIPv4, 127, 0, 0, 1, 0, port}); err != nil {
					t.Fatal(err)
				}

				upstream, err := listener.AcceptTCP()
				if err != nil {
					t.Fatal(err)
				}
				defer upstream.Close()
				if err := upstream.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if stage == "command" {
					request, err := socks5Handshake(upstream, socks5Auth{})
					if err != nil || request.command != cmd.code || (cmd.code == socks5CmdUDP && request.reserved != socks5UDPOverTCP) {
						t.Fatalf("upstream request=%+v err=%v", request, err)
					}
				} else {
					var greeting [3]byte
					if _, err := io.ReadFull(upstream, greeting[:]); err != nil {
						t.Fatal(err)
					}
					if stage == "auth" {
						if err := writeFull(upstream, []byte{socks5Version, socks5UserPass}); err != nil {
							t.Fatal(err)
						}
						auth := make([]byte, 3+len(cfg.UpstreamUsername)+len(cfg.UpstreamPassword))
						if _, err := io.ReadFull(upstream, auth); err != nil {
							t.Fatal(err)
						}
					}
				}
				if stage == "command" {
					if err := manager.Update(proxyCfg); err != nil {
						t.Fatal(err)
					}
				} else {
					manager.Close()
				}
				var b [1]byte
				if _, err := upstream.Read(b[:]); !errors.Is(err, io.EOF) {
					t.Fatalf("expected the stalled upstream to close, got %v", err)
				}
				_, reply, err := readSOCKS5Reply(client)
				if err != nil || reply != socks5ReplyHostUnreach {
					t.Fatalf("client failure reply=%d err=%v", reply, err)
				}
			})
		}
	}
}

func TestSOCKS5UpstreamVirtualDialDeadline(t *testing.T) {
	mgr := useSOCKS5VirtualManager(t)
	const addr = "@socks5-upstream-full"
	listener, err := mgr.Listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	for range cap(listener.(*VirtServer).accept) {
		conn, err := mgr.Dial(addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		conn, err := openUpstreamUDPOverTCP(ctx, socks5Upstream{addr: addr}, nil)
		if conn != nil {
			_ = conn.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("full virtual queue returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream dial did not time out on a full virtual accept queue")
	}
}

func useSOCKS5VirtualManager(t *testing.T) *VirtSrvMgr {
	t.Helper()
	old := VSMgr
	mgr := NewVirtSrvMgr(context.Background())
	VSMgr = mgr
	t.Cleanup(func() {
		_ = mgr.Close()
		VSMgr = old
	})
	return mgr
}

func dialSOCKS5NoAuth(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := socks5ClientNegotiate(conn, socks5Auth{}); err != nil {
		t.Fatal(err)
	}
	return conn
}

func listenTCPEcho(t *testing.T, request, response string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, len(request))
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != request {
			return
		}
		_, _ = conn.Write([]byte(response))
	}()
	return ln.Addr().String()
}

func listenUDPEcho(t *testing.T, network string, ip net.IP) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
	if err != nil {
		if network == "udp6" {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 128)
		n, source, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		_, _ = conn.WriteToUDP(buf[:n], source)
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

func writeSOCKS5Connect(conn net.Conn, hostport string) error {
	host, portText, err := net.SplitHostPort(hostport)
	if err != nil {
		return err
	}
	port, err := net.LookupPort("tcp", portText)
	if err != nil {
		return err
	}
	req := []byte{socks5Version, socks5CmdTCP, 0x00, socks5AtypIPv4}
	req = append(req, net.ParseIP(host).To4()...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	req = append(req, portBuf[:]...)
	_, err = conn.Write(req)
	return err
}

func negotiateSOCKS5UserPass(t *testing.T, client net.Conn, user, pass string) []byte {
	t.Helper()
	if _, err := client.Write([]byte{socks5Version, 0x01, socks5UserPass}); err != nil {
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(client, method); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(method, []byte{socks5Version, socks5UserPass}) {
		t.Fatalf("method reply = %v", method)
	}
	payload := []byte{socks5UserPassVersion, byte(len(user))}
	payload = append(payload, user...)
	payload = append(payload, byte(len(pass)))
	payload = append(payload, pass...)
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	status := make([]byte, 2)
	if _, err := io.ReadFull(client, status); err != nil {
		t.Fatal(err)
	}
	return status
}
