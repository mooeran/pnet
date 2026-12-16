package service

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"pnet/config"
)

func TestProxyManagerUpdateRollsBackOnFtunBindFailure(t *testing.T) {
	echoAddr := newEchoTCPServer(t)
	initialListen := reserveTCPAddr(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pm := newProxyManager(ctx, nil, "")
	defer pm.Close()

	if err := pm.Update(&config.Config{
		Ftun: []config.FtunConfig{{Listen: initialListen, Target: echoAddr}},
	}); err != nil {
		t.Fatalf("first Update: %v", err)
	}
	assertFtunEcho(t, initialListen, "rollback-before")

	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("blocker listen: %v", err)
	}
	defer blocker.Close()

	err = pm.Update(&config.Config{
		Ftun: []config.FtunConfig{{Listen: blocker.Addr().String(), Target: echoAddr}},
	})
	if err == nil {
		t.Fatal("expected bind failure during reload")
	}
	if !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("expected address-in-use error, got: %v", err)
	}

	assertFtunEcho(t, initialListen, "rollback-after")

	pm.mu.Lock()
	if pm.ftun == nil || len(pm.ftun.listeners) != 1 {
		pm.mu.Unlock()
		t.Fatal("expected original ftun service to be restored")
	}
	if got := pm.ftun.listeners[0].Addr().String(); got != initialListen {
		pm.mu.Unlock()
		t.Fatalf("restored ftun listen addr = %s, want %s", got, initialListen)
	}
	pm.mu.Unlock()
}

func TestStartFtunClosesEarlierListenersOnBindFailure(t *testing.T) {
	firstAddr := reserveTCPAddr(t)
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("blocker listen: %v", err)
	}
	defer blocker.Close()

	_, err = startFtun(context.Background(), []config.FtunConfig{
		{Listen: firstAddr, Target: "127.0.0.1:1"},
		{Listen: blocker.Addr().String(), Target: "127.0.0.1:1"},
	}, nil)
	if err == nil {
		t.Fatal("startFtun returned nil error for occupied second listener")
	}
	ln, err := net.Listen("tcp", firstAddr)
	if err != nil {
		t.Fatalf("first listener leaked after startup failure: %v", err)
	}
	ln.Close()
}

func TestProxyManagerRejectsDuplicateFtunListen(t *testing.T) {
	echoAddr := newEchoTCPServer(t)
	initialListen := reserveTCPAddr(t)
	duplicateListen := reserveTCPAddr(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pm := newProxyManager(ctx, nil, "")
	defer pm.Close()

	if err := pm.Update(&config.Config{
		Ftun: []config.FtunConfig{{Listen: initialListen, Target: echoAddr}},
	}); err != nil {
		t.Fatalf("first Update: %v", err)
	}

	err := pm.Update(&config.Config{
		Ftun: []config.FtunConfig{
			{Listen: duplicateListen, Target: echoAddr},
			{Listen: duplicateListen, Target: echoAddr},
		},
	})
	if err == nil {
		t.Fatal("expected duplicate ftun listen error")
	}
	if !strings.Contains(err.Error(), "duplicate ftun listen address") {
		t.Fatalf("expected duplicate-listen error, got: %v", err)
	}

	assertFtunEcho(t, initialListen, "duplicate-rollback")
}

func TestApplyMergedConfigRetriesAfterProxyReloadFailure(t *testing.T) {
	echoAddr := newEchoTCPServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	initial := &config.Config{}
	runtime := &nodeRuntime{
		mergedCfg:             initial,
		lastAppliedConfigHash: configHash(initial),
		relayRefreshCh:        make(chan struct{}, 1),
	}
	pm := newProxyManager(ctx, nil, "")
	runtime.proxyMgr = pm
	defer pm.Close()
	if err := pm.Update(initial); err != nil {
		t.Fatalf("initial Update: %v", err)
	}

	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("blocker listen: %v", err)
	}
	wanted := &config.Config{Ftun: []config.FtunConfig{{Listen: blocker.Addr().String(), Target: echoAddr}}}
	wantedHash := configHash(wanted)
	runtime.applyMergedConfig(ctx, wanted, "test")
	if runtime.lastAppliedConfigHash == wantedHash {
		t.Fatal("failed reload committed the new config hash")
	}
	if err := blocker.Close(); err != nil {
		t.Fatalf("close blocker: %v", err)
	}

	runtime.applyMergedConfig(ctx, wanted, "test-retry")
	if runtime.lastAppliedConfigHash != wantedHash {
		t.Fatal("same config was not retried after reload failure")
	}
	assertFtunEcho(t, wanted.Ftun[0].Listen, "hash-retry")
}

func reserveTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve listen addr: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close reserve listener: %v", err)
	}
	return addr
}

func assertFtunEcho(t *testing.T, listenAddr, payload string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", listenAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial ftun listener %s: %v", listenAddr, err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	if got := string(buf); got != payload {
		t.Fatalf("echo payload = %q, want %q", got, payload)
	}
}

func TestSOCKS5MultipleListenersRollback(t *testing.T) {
	mgr := useSOCKS5VirtualManager(t)
	pm := newProxyManager(t.Context(), nil, "")
	defer pm.Close()
	cfg := &config.Config{Socks5: config.SocksProxyConfig{Enabled: true, Listeners: []config.SocksListenerConfig{
		{Listen: "@one", Upstream: "@one-tun"}, {Listen: "@two", Upstream: "@two-tun"}, {Listen: "@three", Upstream: "@three-tun"},
	}}}
	if err := pm.Update(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Socks5.Listeners[0].Listen = "@partial"
	cfg.Socks5.Listeners[1].Listen = "@occupied"
	blocker, err := mgr.Listen("@occupied")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	if err := pm.Update(cfg); err == nil {
		t.Fatal("expected bind failure")
	}
	if mgr.serverByName("@partial") != nil {
		t.Fatal("partial listener leaked")
	}
	for _, addr := range []string{"@one", "@two", "@three"} {
		if mgr.serverByName(addr) == nil {
			t.Fatalf("%s not restored", addr)
		}
	}
	pm.Close()
	for _, addr := range []string{"@one", "@two", "@three"} {
		if mgr.serverByName(addr) != nil {
			t.Fatalf("%s not closed", addr)
		}
	}
}
