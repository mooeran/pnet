package service

// ftun implements local port-forward tunnels.
//
// Each FtunConfig entry causes pnet to listen on a local address and
// proxy accepted connections either through the p2p tunnel protocol
// (target prefix "$"), a virtual in-process dial (target prefix "@"),
// directly via TCP/Unix socket, or optionally through an upstream SOCKS5
// proxy (socks5_proxy field).
//
// Listen address formats:
//
//	"127.0.0.1:15432"      — TCP listener
//	"/run/myapp.sock"      — Unix socket listener (socket file is removed and recreated)
//	"unix:///run/app.sock" — Unix socket listener (explicit scheme)
//	"@name"                — Virtual listener (in-process, requires InitVSMgr)
//
// Target syntax:
//
//	"$peer_name/resource_name" — resolve peer_name via the naming service,
//	                             then dial resource_name via the tunnel protocol.
//	                             Both components may contain dots; the first "/"
//	                             is the delimiter.
//	"host:port"                — plain TCP dial; routed via socks5_proxy when set.
//	"/path/to.sock"            — Unix socket dial (socks5_proxy ignored).
//	"unix:///path/to.sock"     — Unix socket dial (socks5_proxy ignored).
//	"@name"                    — Virtual dial to an in-process listener (socks5_proxy ignored).
//
// socks5_proxy syntax (only applied when target is a plain TCP address):
//
//	"host:port"               — upstream SOCKS5 proxy reachable over plain TCP.
//	"@name"                   — virtual in-process SOCKS5 proxy.
//	"$peer_name/resource_name"— P2P tunnel connection used as SOCKS5 proxy.

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"pnet/config"
	"pnet/tunnel"

	"golang.org/x/net/proxy"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	log "github.com/sirupsen/logrus"
)

// ftunService holds the state for all running port-forward listeners.
type ftunService struct {
	listeners []net.Listener
	cancel    context.CancelFunc
}

// startFtun launches all ftun listeners defined in cfg.
// It uses runtime.resolvePeer for "$peer" style targets.
// If any listener fails to start, previously opened listeners are closed.
func startFtun(ctx context.Context, cfg []config.FtunConfig, runtime *nodeRuntime) (*ftunService, error) {
	if len(cfg) == 0 {
		return nil, nil
	}
	if err := validateFtunConfig(cfg); err != nil {
		return nil, err
	}
	svcCtx, cancel := context.WithCancel(ctx)
	svc := &ftunService{cancel: cancel}
	for _, entry := range cfg {
		ln, err := NetListen(entry.Listen)
		if err != nil {
			svc.close()
			return nil, fmt.Errorf("ftun listen %s: %w", entry.Listen, err)
		}
		svc.listeners = append(svc.listeners, ln)
		log.WithField("listen", entry.Listen).Info("pnet ftun listener started")
		log.WithFields(log.Fields{"listen": entry.Listen, "target": entry.Target, "socks5_proxy": entry.Socks5Proxy}).Debug("pnet ftun route configured")
		go runFtunListener(svcCtx, ln, entry.Target, entry.Socks5Proxy, runtime)
	}
	return svc, nil
}

func validateFtunConfig(cfg []config.FtunConfig) error {
	seen := make(map[string]int, len(cfg))
	for idx, entry := range cfg {
		listen := strings.TrimSpace(entry.Listen)
		if listen == "" {
			return fmt.Errorf("ftun entry %d: listen is required", idx+1)
		}
		if listen != entry.Listen {
			return fmt.Errorf("ftun entry %d: listen must not have leading or trailing whitespace", idx+1)
		}
		target := strings.TrimSpace(entry.Target)
		if target == "" {
			return fmt.Errorf("ftun entry %d: target is required", idx+1)
		}
		if target != entry.Target {
			return fmt.Errorf("ftun entry %d: target must not have leading or trailing whitespace", idx+1)
		}
		if entry.Socks5Proxy != strings.TrimSpace(entry.Socks5Proxy) {
			return fmt.Errorf("ftun entry %d: socks5_proxy must not have leading or trailing whitespace", idx+1)
		}
		if strings.HasPrefix(target, "$") {
			peerName, resourceName, err := parseP2PAddr(target[1:])
			if err != nil || peerName == "" || resourceName == "" {
				return fmt.Errorf("ftun entry %d: invalid p2p target %q: expected $peer_name/resource_name", idx+1, target)
			}
		}
		if prevIdx, ok := seen[listen]; ok {
			return fmt.Errorf("duplicate ftun listen address %q at entries %d and %d", listen, prevIdx+1, idx+1)
		}
		seen[listen] = idx
	}
	return nil
}

func (s *ftunService) close() {
	if s == nil {
		return
	}
	s.cancel()
	for _, ln := range s.listeners {
		ln.Close()
	}
}

// runFtunListener accepts connections on ln and forwards each one to target.
func runFtunListener(ctx context.Context, ln net.Listener, target, socks5Proxy string, runtime *nodeRuntime) {
	var retryDelay time.Duration
	dialGuard := newFtunDialGuard(32)
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Temporary() {
					if retryDelay == 0 {
						retryDelay = 5 * time.Millisecond
					} else {
						retryDelay *= 2
					}
					if retryDelay > time.Second {
						retryDelay = time.Second
					}
					log.WithError(err).Warn("temporary ftun accept error")
					select {
					case <-time.After(retryDelay):
					case <-ctx.Done():
						return
					}
					continue
				}
				log.WithError(err).Warn("ftun accept error")
				return
			}
		}
		retryDelay = 0
		go handleFtunConn(ctx, conn, target, socks5Proxy, runtime, dialGuard)
	}
}

// handleFtunConn proxies a single accepted connection to target.
func handleFtunConn(ctx context.Context, local net.Conn, target, socks5Proxy string, runtime *nodeRuntime, dialGuard *ftunDialGuard) {
	defer local.Close()
	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := dialGuard.Begin(dialCtx); err != nil {
		return
	}
	remote, err := dialFtunTarget(dialCtx, target, socks5Proxy, runtime)
	dialGuard.End(err)
	if err != nil {
		log.WithError(err).WithField("target", target).Debug("ftun dial target failed")
		return
	}
	defer remote.Close()
	proxyBidirectionalCopy(local, remote)
}

type ftunDialGuard struct {
	slots chan struct{}
	mu    sync.Mutex
	fails int
}

func newFtunDialGuard(limit int) *ftunDialGuard {
	return &ftunDialGuard{slots: make(chan struct{}, max(1, limit))}
}

func (g *ftunDialGuard) Begin(ctx context.Context) error {
	select {
	case g.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}

	g.mu.Lock()
	failures := g.fails
	g.mu.Unlock()
	if failures == 0 {
		return nil
	}
	delay := 100 * time.Millisecond * time.Duration(1<<min(failures-1, 4))
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		<-g.slots
		return ctx.Err()
	}
}

func (g *ftunDialGuard) End(err error) {
	g.mu.Lock()
	if err == nil {
		g.fails = 0
	} else {
		g.fails = min(g.fails+1, 5)
	}
	g.mu.Unlock()
	<-g.slots
}

// dialFtunTarget dials the tunnel or direct target and returns a net.Conn.
//
// "$peer_name/resource_name" → p2p tunnel dial (socks5Proxy ignored)
// "@name"                    → virtual dial via VSMgr (socks5Proxy ignored)
// "/path" or "unix://…"      → Unix socket dial (socks5Proxy ignored)
// "host:port"                → plain TCP; routed via socks5Proxy when non-empty
func dialFtunTarget(ctx context.Context, target, socks5Proxy string, runtime *nodeRuntime) (net.Conn, error) {
	if strings.HasPrefix(target, "$") {
		return dialP2PTarget(ctx, target[1:], runtime)
	}
	// Virtual (@name) and Unix socket targets bypass the SOCKS5 proxy.
	if strings.HasPrefix(target, "@") || strings.HasPrefix(target, "/") || strings.HasPrefix(target, "unix://") {
		return netVirtDial(ctx, target)
	}
	// Plain TCP: optionally route through upstream SOCKS5 proxy.
	if runtime != nil {
		rewritten, err := runtime.rewriteHostPort(target)
		if err != nil {
			return nil, err
		}
		target = rewritten
	}
	if socks5Proxy != "" {
		return dialViaSocks5(ctx, socks5Proxy, target, runtime)
	}
	return netVirtDial(ctx, target)
}

// singleConnDialer is a proxy.Dialer backed by a pre-established connection.
// proxy.SOCKS5 calls forward.Dial to reach the proxy; we hand it the already-
// connected proxyConn so the handshake runs over the correct transport.
type singleConnDialer struct{ conn net.Conn }

func (d *singleConnDialer) Dial(_, _ string) (net.Conn, error) { return d.conn, nil }

// dialViaSocks5 connects to target ("host:port") through an upstream SOCKS5
// proxy.  proxyAddr may be a plain TCP address ("host:port"), a virtual
// in-process address ("@name"), or a P2P resource address ("$peer/resource").
func dialViaSocks5(ctx context.Context, proxyAddr, target string, runtime *nodeRuntime) (net.Conn, error) {
	if runtime != nil {
		rewritten, err := runtime.rewriteHostPort(target)
		if err != nil {
			return nil, err
		}
		target = rewritten
	}
	var (
		proxyConn net.Conn
		err       error
	)
	switch {
	case strings.HasPrefix(proxyAddr, "$"):
		if runtime == nil {
			return nil, fmt.Errorf("p2p socks5 proxy %s requires node runtime", proxyAddr)
		}
		proxyConn, err = dialP2PTarget(ctx, proxyAddr[1:], runtime)
	case strings.HasPrefix(proxyAddr, "@") || strings.HasPrefix(proxyAddr, "/") || strings.HasPrefix(proxyAddr, "unix://"):
		proxyConn, err = netVirtDial(ctx, proxyAddr)
	default:
		proxyConn, err = (&net.Dialer{}).DialContext(ctx, "tcp", proxyAddr)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to socks5 proxy %s: %w", proxyAddr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = proxyConn.SetDeadline(deadline)
	}
	pd, err := proxy.SOCKS5("tcp", proxyAddr, nil, &singleConnDialer{proxyConn})
	if err != nil {
		proxyConn.Close()
		return nil, fmt.Errorf("create socks5 dialer via %s: %w", proxyAddr, err)
	}
	conn, err := pd.Dial("tcp", target)
	if err != nil {
		proxyConn.Close()
		return nil, fmt.Errorf("socks5 CONNECT to %s via %s: %w", target, proxyAddr, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// parseP2PAddr splits a "peer_name/resource_name" string (the part after the
// leading "$") into its two components.  The first "/" is the delimiter, so
// dots are allowed in both peer_name and resource_name without ambiguity.
func parseP2PAddr(target string) (peerName, resourceName string, err error) {
	slash := strings.Index(target, "/")
	if slash < 0 {
		return "", "", fmt.Errorf("invalid p2p target %q: expected $peer_name/resource_name", "$"+target)
	}
	return target[:slash], target[slash+1:], nil
}

// dialP2PTarget resolves peer_name and dials resource_name via the tunnel protocol.
func dialP2PTarget(ctx context.Context, target string, runtime *nodeRuntime) (net.Conn, error) {
	if runtime == nil {
		return nil, fmt.Errorf("p2p target %s requires node runtime", target)
	}
	peerName, resourceName, err := parseP2PAddr(target)
	if err != nil {
		return nil, err
	}

	resolved, err := runtime.resolvePeer(ctx, peerName)
	if err != nil {
		return nil, fmt.Errorf("resolve peer %s: %w", peerName, err)
	}
	peerID, err := libp2ppeer.Decode(resolved.PeerID)
	if err != nil {
		return nil, fmt.Errorf("decode peerid %s: %w", resolved.PeerID, err)
	}
	maddrs := make([]ma.Multiaddr, 0, len(resolved.Addrs))
	for _, addrStr := range resolved.Addrs {
		maddr, err := ma.NewMultiaddr(addrStr)
		if err != nil {
			log.WithError(err).WithField("addr", addrStr).Warn("ftun: skip invalid multiaddr")
			continue
		}
		maddrs = append(maddrs, maddr)
	}
	if len(resolved.Addrs) > 0 && len(maddrs) == 0 {
		return nil, fmt.Errorf("peer %s has no valid multiaddrs", peerName)
	}
	addrInfo := libp2ppeer.AddrInfo{ID: peerID, Addrs: maddrs}
	return tunnel.Dial(ctx, runtime.host, addrInfo, peerName, resourceName)
}
