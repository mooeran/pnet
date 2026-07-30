package service

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestHTTPConnectViaSocks5(t *testing.T) {
	echoAddr := newEchoTCPServer(t)
	proxyAddr := newNoAuthSocks5Server(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test http proxy: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	restore := setProxyIdleTestState(50*time.Millisecond, 1)
	defer restore()

	done := make(chan struct{})
	go func() {
		defer close(done)
		server, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		handleHTTPProxyConn(ctx, server, proxyAddr, nil)
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial test http proxy: %v", err)
	}
	defer client.Close()

	client.SetDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	if _, err := fmt.Fprintf(client, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr); err != nil {
		t.Fatalf("write connect request: %v", err)
	}

	br := bufio.NewReader(client)
	resp, err := io.ReadAll(io.LimitReader(br, 39))
	if err != nil {
		t.Fatalf("read connect response: %v", err)
	}
	if string(resp) != "HTTP/1.1 200 Connection established\r\n\r\n" {
		t.Fatalf("unexpected connect response: %q", string(resp))
	}

	if _, err := client.Write([]byte("via-http-socks5")); err != nil {
		t.Fatalf("write tunneled payload: %v", err)
	}
	got := make([]byte, len("via-http-socks5"))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read tunneled payload: %v", err)
	}
	if string(got) != "via-http-socks5" {
		t.Fatalf("unexpected tunneled echo: %q", string(got))
	}

	client.Close()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("handleHTTPProxyConn did not exit after idle timeout")
	}
}

func TestHTTPForwardViaSocks5(t *testing.T) {
	var originAddr string
	originAddr = newHTTPOriginServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.Host != originAddr {
			t.Fatalf("unexpected host: %s", r.Host)
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "via-http-forward")
	})
	proxyAddr := newNoAuthSocks5Server(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test http proxy: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		server, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		handleHTTPProxyConn(ctx, server, proxyAddr, nil)
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial test http proxy: %v", err)
	}
	defer client.Close()

	client.SetDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
	if _, err := fmt.Fprintf(client, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nUser-Agent: test\r\n\r\n", originAddr, originAddr); err != nil {
		t.Fatalf("write proxy request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read proxy response: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if string(body) != "via-http-forward" {
		t.Fatalf("unexpected response body: %q", string(body))
	}

	<-done
}

func newHTTPOriginServer(t *testing.T, handler func(http.ResponseWriter, *http.Request)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("http origin listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	srv := &http.Server{Handler: http.HandlerFunc(handler)}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	go srv.Serve(ln) //nolint:errcheck
	return ln.Addr().String()
}
