package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"pnet/build"
	"pnet/config"
	"pnet/enroll"
	"pnet/pki"
	"pnet/relaysvc"
	"pnet/security/bizidentity"
	"pnet/security/biztls"
	"pnet/security/certholder"
	"pnet/tunnel"
	"pnet/vpn"

	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/quicreuse"
	"gopkg.in/natefinch/lumberjack.v2"

	libp2p "github.com/libp2p/go-libp2p"
	libp2pcontrol "github.com/libp2p/go-libp2p/core/control"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	libp2phost "github.com/libp2p/go-libp2p/core/host"
	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	rcmgr "github.com/libp2p/go-libp2p/p2p/host/resource-manager"
	libp2pws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/quic-go/quic-go"
	log "github.com/sirupsen/logrus"
	"github.com/urfave/cli/v2"
)

func Run(ctx *cli.Context) error {
	runCtx, stop := signal.NotifyContext(ctx.Context, os.Interrupt, syscall.SIGTERM)
	defer stop()
	reload, stopReload := newPathReloadSignal()
	defer stopReload()
	configPath := ctx.String("config")
	if strings.TrimSpace(configPath) == "" {
		return fmt.Errorf("config path is required")
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	// CLI flags override config-file log settings.
	if v := ctx.String("log-file"); v != "" {
		cfg.Log.File = v
	}
	if v := ctx.String("log-level"); v != "" {
		cfg.Log.Level = v
	}
	initLogger(cfg.Log)
	certFile := firstNonEmpty(ctx.String("cert-file"), cfg.P2P.NodeCertFile)
	keyFile := firstNonEmpty(ctx.String("key-file"), cfg.P2P.NodeKeyFile)
	verifyResult, err := pki.VerifyCertificate(pki.VerifyOptions{
		CertFile: certFile,
		CAFiles:  cfg.P2P.CAFiles,
		CRLFiles: cfg.P2P.Policy.CRLFiles,
		KeyFile:  keyFile,
	})
	if err != nil {
		return err
	}
	peerKey, err := pki.Libp2pPrivateKeyFromFile(keyFile)
	if err != nil {
		return err
	}
	if ctx.Bool("print-identity") {
		peerID, err := libp2ppeer.IDFromPrivateKey(peerKey)
		if err != nil {
			return fmt.Errorf("derive peerid: %w", err)
		}
		if certPeerID := strings.TrimSpace(verifyResult.Identity.PeerID); certPeerID != "" && certPeerID != peerID.String() {
			return fmt.Errorf("peerid mismatch: cert=%s key=%s", certPeerID, peerID)
		}
		_, err = fmt.Fprintf(ctx.App.Writer, "peername=%s\npeerid=%s\n", verifyResult.Identity.PeerName, peerID)
		return err
	}
	sec, err := newHostSecurity(cfg, peerKey)
	if err != nil {
		return err
	}
	host, verifiedPeers, err := newHostWithSecurity(cfg, peerKey, sec)
	if err != nil {
		return err
	}
	defer host.Close()

	log.Info("pnet host started")
	log.WithFields(log.Fields{
		"peername":       verifyResult.Identity.PeerName,
		"groups":         verifyResult.Identity.Groups,
		"peerid":         host.ID().String(),
		"boot_addrs":     cfg.P2P.BootAddrs,
		"listen_addrs":   host.Addrs(),
		"chain_verified": verifyResult.ChainVerified,
	}).Debug("pnet host identity and topology")

	runtime := newNodeRuntime(cfg, host, verifyResult.Identity, verifiedPeers)
	defer runtime.paths.stop()
	runtime.localCerts = sec.certs
	runtime.revocations = sec.revocations
	sec.setInboundChecker(runtime.allowUpgradedInboundConn)
	// Attach proxyMgr before runtime.start() so an early member-sync config apply
	// can immediately reload services instead of being dropped while proxyMgr is nil.
	proxyMgr := newProxyManager(runCtx, runtime, keyFile)
	runtime.proxyMgr = proxyMgr
	defer proxyMgr.Close()

	// Initialise the virtual-network manager so that '@name' addresses can be
	// used as listen/dial targets in socks5, http, sni, ftun and resources.
	InitVSMgr(runCtx, cfg.VirtualNetwork.BufferSizeValue())

	// Create the tunnel resource service now so it is available before
	// runtime.start() begins background networking. UpdateResources is called
	// after each successful remote config merge, so resources pushed by the
	// center become active without restarting the process.
	tunnelSvc := tunnel.New(runtime.streamHost, cfg.Resources, func(id libp2ppeer.ID) (pki.Identity, bool) {
		return verifiedPeers.VerifiedIdentity(id)
	})
	tunnelSvc.SetAuthorizer(runtime.authorizeInboundResource)
	if VSMgr != nil {
		tunnelSvc.SetVirtDial(VSMgr.Dial)
	}
	runtime.tunnelSvc = tunnelSvc
	if len(cfg.Resources) > 0 {
		log.WithField("resource_count", len(cfg.Resources)).Info("pnet tunnel service started")
	}

	var webUIBackend *webuiBackend
	if cfg.WebUI.Enabled {
		webUIBackend, err = newWebUIBackend(runCtx, runtime, nil, configPath)
		if err != nil {
			return fmt.Errorf("web_ui: %w", err)
		}
		runtime.setRegistryPresenceHook(webUIBackend.noteRegistryPresenceHeartbeat)
	}

	var enrollSrv *enroll.Server
	if cfg.EnrollServer.Enabled {
		var err error
		enrollSrv, err = startEnrollServer(runCtx, runtime)
		if err != nil {
			return err
		}
	}

	if err := runtime.start(runCtx); err != nil {
		return err
	}

	// Local-only status endpoint for `pnet peers`; keyed by the CLI config
	// path. Failure is non-fatal: the data plane must keep running even when
	// the user cache dir is absent or unwritable.
	statusServer, err := startPeerStatusServer(configPath, runtime.collectPeerStatus)
	if err != nil {
		log.WithError(err).Warn("pnet peers daemon status endpoint unavailable; `pnet peers` cannot query this daemon")
	} else {
		defer func() {
			closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer closeCancel()
			statusServer.Close(closeCtx) //nolint:errcheck // shutdown best-effort; must not block host teardown long
		}()
	}

	if enrollSrv != nil {
		if statusServer != nil {
			statusServer.Handle(enroll.AdminPathPrefix, enrollSrv.AdminHandler())
		} else {
			log.Warn("enroll: admin commands unavailable because the local status endpoint failed to start")
		}
	}
	if webUIBackend != nil {
		webUIBackend.enrollSrv = enrollSrv
		webUISrv, err := serveWebUIServer(runCtx, runtime, webUIBackend)
		if err != nil {
			return err
		}
		defer func() {
			closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer closeCancel()
			_ = webUISrv.Shutdown(closeCtx)
		}()
	}
	if cfg.Enroll.AutoRenewEnabled() {
		go runtime.certRenewLoop(runCtx)
	}

	// Start relay service if enabled, enforcing receiver-side control ACL.
	if _, err := relaysvc.StartWithACL(host, cfg.P2P.RelayService, runtime.relayACLFilter()); err != nil {
		return fmt.Errorf("relay service: %w", err)
	}

	// Use runtime.currentMergedConfig() instead of the original cfg so any remote config that
	// arrived during runtime.start() is applied on the first service bring-up.
	if err := proxyMgr.Update(runtime.currentMergedConfig()); err != nil {
		return err
	}

	return waitForSignal(runCtx, host, runtime, configPath, reload)
}

func RunPing(ctx *cli.Context) error {
	target := strings.TrimSpace(ctx.String("target"))
	if target == "" {
		return fmt.Errorf("target peername is required")
	}
	configPath := ctx.String("config")
	if strings.TrimSpace(configPath) == "" {
		return fmt.Errorf("config path is required")
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	certFile := firstNonEmpty(ctx.String("cert-file"), cfg.P2P.NodeCertFile)
	keyFile := firstNonEmpty(ctx.String("key-file"), cfg.P2P.NodeKeyFile)
	verifyResult, err := pki.VerifyCertificate(pki.VerifyOptions{
		CertFile: certFile,
		CAFiles:  cfg.P2P.CAFiles,
		CRLFiles: cfg.P2P.Policy.CRLFiles,
		KeyFile:  keyFile,
	})
	if err != nil {
		return err
	}
	peerKey, err := pki.Libp2pPrivateKeyFromFile(keyFile)
	if err != nil {
		return err
	}
	host, verifiedPeers, err := newClientHost(cfg, peerKey)
	if err != nil {
		return err
	}
	defer host.Close()
	runtime := newNodeRuntime(cfg, host, verifyResult.Identity, verifiedPeers)
	pingCtx, cancel := context.WithTimeout(ctx.Context, 10*time.Second)
	defer cancel()
	rtt, err := runtime.pingPeer(pingCtx, target)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "target=%s rtt=%s\n", target, rtt)
	return err
}

// hostSecurity is the mutable security state shared by the transports and the
// runtime: the renewable local certificate, runtime-learned CRLs, and the
// synchronous inbound connection gater.
type hostSecurity struct {
	certs        *certholder.Holder
	revocations  *pki.CRLSet
	inboundGater *quicIdentityGater
}

func (s *hostSecurity) setInboundChecker(fn func(libp2pnetwork.Conn) bool) {
	if s == nil || s.inboundGater == nil {
		return
	}
	s.inboundGater.SetInboundChecker(fn)
}

func newHostSecurity(cfg *config.Config, privKey libp2pcrypto.PrivKey) (*hostSecurity, error) {
	peerID, err := libp2ppeer.IDFromPrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("derive local peerid: %w", err)
	}
	certs, err := certholder.Load(cfg.P2P.NodeCertFile, cfg.P2P.NodeKeyFile, peerID.String())
	if err != nil {
		return nil, err
	}
	revocations := pki.NewCRLSet()
	loadInitialCRLs(cfg, revocations)
	return &hostSecurity{certs: certs, revocations: revocations}, nil
}

func newHost(cfg *config.Config, privKey libp2pcrypto.PrivKey) (libp2phost.Host, verifiedIdentityProvider, error) {
	sec, err := newHostSecurity(cfg, privKey)
	if err != nil {
		return nil, nil, err
	}
	return newHostWithSecurity(cfg, privKey, sec)
}

func newHostWithSecurity(cfg *config.Config, privKey libp2pcrypto.PrivKey, sec *hostSecurity) (libp2phost.Host, verifiedIdentityProvider, error) {
	options, verifiedPeers, err := hostOptions(cfg, privKey, false, sec)
	if err != nil {
		return nil, nil, err
	}
	if len(cfg.P2P.ListenAddrs) > 0 {
		options = append(options, libp2p.ListenAddrStrings(cfg.P2P.ListenAddrs...))
	}
	if len(cfg.P2P.ExternalAddrs) > 0 {
		extAddrs := make([]ma.Multiaddr, 0, len(cfg.P2P.ExternalAddrs))
		for _, s := range cfg.P2P.ExternalAddrs {
			maddr, err := ma.NewMultiaddr(s)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid external_addr %q: %w", s, err)
			}
			extAddrs = append(extAddrs, maddr)
		}
		options = append(options, libp2p.AddrsFactory(func(current []ma.Multiaddr) []ma.Multiaddr {
			return append(current, extAddrs...)
		}))
	}
	host, err := libp2p.New(options...)
	return host, verifiedPeers, err
}

func newClientHost(cfg *config.Config, privKey libp2pcrypto.PrivKey) (libp2phost.Host, verifiedIdentityProvider, error) {
	sec, err := newHostSecurity(cfg, privKey)
	if err != nil {
		return nil, nil, err
	}
	options, verifiedPeers, err := hostOptions(cfg, privKey, true, sec)
	if err != nil {
		return nil, nil, err
	}
	host, err := libp2p.New(options...)
	return host, verifiedPeers, err
}

func hostOptions(cfg *config.Config, privKey libp2pcrypto.PrivKey, clientOnly bool, sec *hostSecurity) ([]libp2p.Option, verifiedIdentityProvider, error) {
	idlePolicy, err := cfg.P2P.TunnelIdlePolicy()
	if err != nil {
		return nil, nil, err
	}
	configureProxyIdle(idlePolicy.NormalTimeout)
	tunnel.ConfigureIdlePolicy(
		cfg.P2P.StreamsPerPeerInt(),
		idlePolicy.NormalTimeout,
		idlePolicy.PressureTimeout,
		idlePolicy.CriticalTimeout,
		idlePolicy.PressureRatio,
		idlePolicy.CriticalRatio,
	)
	options := []libp2p.Option{
		libp2p.Identity(privKey),
		libp2p.UserAgent("pnet/" + build.AppVersion()),
	}
	rcmgr, err := newResourceManager(cfg)
	if err != nil {
		return nil, nil, err
	}
	options = append(options, libp2p.ResourceManager(rcmgr))
	options = append(options, libp2p.QUICReuse(quicreuse.NewConnManager, quicReuseOptions(cfg, rcmgr)...))
	if clientOnly {
		options = append(options, libp2p.NoListenAddrs)
	}
	peerID, err := libp2ppeer.IDFromPrivateKey(privKey)
	if err != nil {
		return nil, nil, fmt.Errorf("derive local peerid: %w", err)
	}
	quicIdentity, err := bizidentity.New(peerID, sec.certs, cfg.P2P.CAFiles, cfg.P2P.Policy.CRLFiles, sec.revocations)
	if err != nil {
		return nil, nil, err
	}
	securityTransport, err := biztls.New(peerID, sec.certs, cfg.P2P.CAFiles, cfg.P2P.Policy.CRLFiles, sec.revocations)
	if err != nil {
		return nil, nil, err
	}
	quicGater := &quicIdentityGater{identity: quicIdentity, pathListener: cfg.P2P.PathOptimization.Accept && !clientOnly}
	diagnostics := newConnectionDiagnostics()
	if sec != nil {
		sec.inboundGater = quicGater
	}

	// When obfs is enabled, wrap biztls with the obfuscation layer so that
	// TCP/WS connections are encrypted+padded BEFORE the TLS
	// handshake.  QUIC uses its own security path (bizidentity) and is NOT
	// affected — it keeps working unchanged.
	var secForP2P biztls.SecureTransport = securityTransport
	if cfg.P2P.ObfsEnabled() {
		obfsKey, err := deriveObfsKey(cfg.P2P.ObfsKey, cfg.P2P.CAFiles)
		if err != nil {
			return nil, nil, fmt.Errorf("derive obfs key: %w", err)
		}
		secForP2P = newObfsBiztls(securityTransport, obfsKey)
		log.Info("pnet obfs enabled: TCP/WS traffic obfuscated with session-nonce ChaCha20 stream + encrypted length/padding records before biztls")
	}

	options = append(options,
		libp2p.NoTransports,
		libp2p.DefaultMuxers,
		libp2p.Security(string(securityTransport.ID()), func() biztls.SecureTransport { return secForP2P }),
		libp2p.ConnectionGater(quicGater),
		libp2p.Transport(libp2pquic.NewTransport),
	)
	options = append(options, tcpTransportOptions(cfg)...)
	options = append(options,
		libp2p.Transport(libp2pws.New,
			libp2pws.WithTLSConfig(websocketServerTLSConfig(securityTransport)),
			libp2pws.WithTLSClientConfig(websocketClientTLSConfig(securityTransport)),
		),
	)
	if !clientOnly {
		// Enable NAT traversal for nodes that listen on a real address.
		// NATPortMap uses UPnP/NAT-PMP to open a port on the router.
		// EnableNATService helps peers discover their public address.
		// EnableHolePunching attempts direct-connect when both sides are behind NAT.
		options = append(options,
			libp2p.NATPortMap(),
			libp2p.EnableNATService(),
		)
		if cfg.P2P.ConnectionDiagnosticsEnabled() {
			options = append(options, libp2p.EnableHolePunching(holepunch.WithMetricsAndEventTracer(holepunch.NewMetricsTracer(), diagnostics)))
		} else {
			options = append(options, libp2p.EnableHolePunching())
		}
	}
	return options, multiVerifiedIdentityProvider{
		providers:   []verifiedIdentityProvider{securityTransport, quicIdentity},
		diagnostics: diagnostics,
	}, nil
}

func quicReuseOptions(cfg *config.Config, rcmgr libp2pnetwork.ResourceManager) []quicreuse.Option {
	return []quicreuse.Option{
		quicreuse.ConnContext(func(ctx context.Context, clientInfo *quic.ClientInfo) (context.Context, error) {
			addr, err := quicreuse.ToQuicMultiaddr(clientInfo.RemoteAddr, quic.Version1)
			if err != nil {
				addr = nil
			}
			scope, err := rcmgr.OpenConnection(libp2pnetwork.DirInbound, false, addr)
			if err != nil {
				return ctx, err
			}
			ctx = libp2pnetwork.WithConnManagementScope(ctx, scope)
			context.AfterFunc(ctx, func() {
				scope.Done()
			})
			return ctx, nil
		}),
		quicreuse.VerifySourceAddress(func(addr net.Addr) bool {
			return rcmgr.VerifySourceAddress(addr)
		}),
		quicreuse.EnableMetrics(nil),
		quicreuse.MaxIncomingStreams(cfg.P2P.StreamsPerPeerValue()),
	}
}

func newResourceManager(cfg *config.Config) (libp2pnetwork.ResourceManager, error) {
	limits := rcmgr.DefaultLimits
	libp2p.SetDefaultServiceLimits(&limits)
	quicStreamLimit := cfg.P2P.StreamsPerPeerInt()
	perPeerTotal := quicStreamLimit * 2
	protocolDirectionLimit := quicStreamLimit * 2
	protocolTotal := quicStreamLimit * 4
	tunnelMemoryLimit := tunnelResourceMemoryLimit(quicStreamLimit)
	raisePeerStreamLimits(&limits, quicStreamLimit)
	raiseSystemStreamLimits(&limits, cfg.P2P.SystemStreamsInt())
	log.WithFields(log.Fields{
		"streams_per_peer":              quicStreamLimit,
		"system_streams":                cfg.P2P.SystemStreamsInt(),
		"system_streams_inbound_limit":  limits.SystemBaseLimit.StreamsInbound,
		"system_streams_outbound_limit": limits.SystemBaseLimit.StreamsOutbound,
		"system_streams_total_limit":    limits.SystemBaseLimit.Streams,
		"peer_streams_inbound_limit":    limits.PeerBaseLimit.StreamsInbound,
		"peer_streams_outbound_limit":   limits.PeerBaseLimit.StreamsOutbound,
		"peer_streams_total_limit":      limits.PeerBaseLimit.Streams,
		"tunnel_memory_limit_bytes":     tunnelMemoryLimit,
	}).Info("libp2p resource limits configured")

	// Tunnel-backed proxy traffic opens many concurrent streams between the same
	// peers. Browser traffic routed through a SOCKS tunnel can keep hundreds of
	// concurrent streams open to the same peer, so keep the protocol-peer limit
	// aligned with the QUIC stream budget rather than the much lower libp2p defaults.
	limits.AddProtocolLimit(
		tunnel.ProtocolID,
		rcmgr.BaseLimit{StreamsInbound: protocolDirectionLimit, StreamsOutbound: protocolDirectionLimit, Streams: protocolTotal, Memory: tunnelMemoryLimit},
		rcmgr.BaseLimitIncrease{StreamsInbound: 512, StreamsOutbound: 512, Streams: 1024, Memory: 128 << 20},
	)
	limits.AddProtocolPeerLimit(
		tunnel.ProtocolID,
		rcmgr.BaseLimit{StreamsInbound: quicStreamLimit, StreamsOutbound: quicStreamLimit, Streams: perPeerTotal, Memory: tunnelMemoryLimit},
		rcmgr.BaseLimitIncrease{},
	)
	limits.AddProtocolLimit(
		vpn.ProtocolID,
		rcmgr.BaseLimit{StreamsInbound: protocolDirectionLimit, StreamsOutbound: protocolDirectionLimit, Streams: protocolTotal, Memory: 64 << 20},
		rcmgr.BaseLimitIncrease{StreamsInbound: 256, StreamsOutbound: 256, Streams: 512, Memory: 64 << 20},
	)
	limits.AddProtocolPeerLimit(
		vpn.ProtocolID,
		rcmgr.BaseLimit{StreamsInbound: quicStreamLimit, StreamsOutbound: quicStreamLimit, Streams: perPeerTotal, Memory: 64 << 20},
		rcmgr.BaseLimitIncrease{},
	)

	mgr, err := rcmgr.NewResourceManager(
		rcmgr.NewFixedLimiter(limits.AutoScale()),
		rcmgr.WithTraceReporter(newResourceLimitTraceReporter()),
	)
	if err != nil {
		return nil, fmt.Errorf("create resource manager: %w", err)
	}
	return mgr, nil
}

func raisePeerStreamLimits(limits *rcmgr.ScalingLimitConfig, streamLimit int) {
	limits.PeerBaseLimit.StreamsInbound = max(limits.PeerBaseLimit.StreamsInbound, streamLimit)
	limits.PeerBaseLimit.StreamsOutbound = max(limits.PeerBaseLimit.StreamsOutbound, streamLimit)
	limits.PeerBaseLimit.Streams = max(limits.PeerBaseLimit.Streams, streamLimit*2)
}

func raiseSystemStreamLimits(limits *rcmgr.ScalingLimitConfig, streamLimit int) {
	if streamLimit <= 0 {
		return
	}
	limits.SystemBaseLimit.StreamsInbound = max(limits.SystemBaseLimit.StreamsInbound, streamLimit)
	limits.SystemBaseLimit.StreamsOutbound = max(limits.SystemBaseLimit.StreamsOutbound, streamLimit)
	limits.SystemBaseLimit.Streams = max(limits.SystemBaseLimit.Streams, streamLimit*2)
}

func tunnelResourceMemoryLimit(streamLimit int) int64 {
	const (
		minimum   = int64(128 << 20)
		perStream = int64(2 << 20)
	)
	limit := int64(streamLimit) * perStream
	if limit < minimum {
		return minimum
	}
	return limit
}

// deriveObfsKey chooses the explicit global obfs_key when configured.
// Otherwise it falls back to a deterministic, order-independent CA-derived key.
func deriveObfsKey(obfsKey string, caFiles []string) ([32]byte, error) {
	if strings.TrimSpace(obfsKey) != "" {
		decoded, err := hex.DecodeString(strings.TrimSpace(obfsKey))
		if err != nil {
			return [32]byte{}, fmt.Errorf("decode obfs_key: %w", err)
		}
		if len(decoded) != 32 {
			return [32]byte{}, fmt.Errorf("obfs_key must decode to 32 bytes, got %d", len(decoded))
		}
		var key [32]byte
		copy(key[:], decoded)
		return key, nil
	}
	return deriveObfsKeyFromCAFiles(caFiles)
}

// deriveObfsKeyFromCAFiles derives a 32-byte obfuscation key by hashing the
// contents of all CA cert files in an order-independent way. Nodes sharing the
// same CA set automatically derive the same key without extra configuration.
func deriveObfsKeyFromCAFiles(caFiles []string) ([32]byte, error) {
	parts := make([][]byte, 0, len(caFiles))
	for _, f := range caFiles {
		data, err := os.ReadFile(f)
		if err != nil {
			return [32]byte{}, fmt.Errorf("read CA file %q: %w", f, err)
		}
		sum := sha256.Sum256(data)
		part := make([]byte, len(sum))
		copy(part, sum[:])
		parts = append(parts, part)
	}
	sort.Slice(parts, func(i, j int) bool {
		return bytes.Compare(parts[i], parts[j]) < 0
	})

	h := sha256.New()
	for _, part := range parts {
		h.Write(part)
	}
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key, nil
}

type multiVerifiedIdentityProvider struct {
	providers   []verifiedIdentityProvider
	diagnostics *connectionDiagnostics
}

type quicIdentityGater struct {
	identity     *bizidentity.Identity
	pathListener bool
	mu           sync.RWMutex
	inboundCheck func(libp2pnetwork.Conn) bool
}

func (g *quicIdentityGater) SetInboundChecker(fn func(libp2pnetwork.Conn) bool) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.inboundCheck = fn
	g.mu.Unlock()
}

func (g *quicIdentityGater) QUICPeerIdentityValue() any {
	return g.identity
}

func (g *quicIdentityGater) QUICPathEnabled() bool {
	return g.pathListener
}

func (*quicIdentityGater) InterceptPeerDial(libp2ppeer.ID) bool {
	return true
}

func (*quicIdentityGater) InterceptAddrDial(libp2ppeer.ID, ma.Multiaddr) bool {
	return true
}

func (*quicIdentityGater) InterceptAccept(libp2pnetwork.ConnMultiaddrs) bool {
	return true
}

func (*quicIdentityGater) InterceptSecured(libp2pnetwork.Direction, libp2ppeer.ID, libp2pnetwork.ConnMultiaddrs) bool {
	return true
}

func (g *quicIdentityGater) InterceptUpgraded(conn libp2pnetwork.Conn) (bool, libp2pcontrol.DisconnectReason) {
	if g == nil || conn == nil || conn.Stat().Direction != libp2pnetwork.DirInbound {
		return true, 0
	}
	g.mu.RLock()
	check := g.inboundCheck
	g.mu.RUnlock()
	if check != nil && !check(conn) {
		return false, 0
	}
	return true, 0
}

func (m multiVerifiedIdentityProvider) VerifiedIdentity(remote libp2ppeer.ID) (pki.Identity, bool) {
	for _, provider := range m.providers {
		if provider == nil {
			continue
		}
		if identity, ok := provider.VerifiedIdentity(remote); ok {
			return identity, true
		}
	}
	return pki.Identity{}, false
}

func (m multiVerifiedIdentityProvider) DeleteVerifiedIdentity(remote libp2ppeer.ID) {
	for _, provider := range m.providers {
		if provider == nil {
			continue
		}
		cache, ok := provider.(interface{ DeleteVerifiedIdentity(libp2ppeer.ID) })
		if !ok {
			continue
		}
		cache.DeleteVerifiedIdentity(remote)
	}
}

func (m multiVerifiedIdentityProvider) VerifyIdentityFromCertChain(certs []*x509.Certificate, expected libp2ppeer.ID) (pki.Identity, error) {
	for _, provider := range m.providers {
		if provider == nil {
			continue
		}
		verifier, ok := provider.(interface {
			VerifyIdentityFromCertChain([]*x509.Certificate, libp2ppeer.ID) (pki.Identity, error)
		})
		if !ok {
			continue
		}
		identity, err := verifier.VerifyIdentityFromCertChain(certs, expected)
		if err == nil {
			return identity, nil
		}
		return pki.Identity{}, err
	}
	return pki.Identity{}, fmt.Errorf("no verified identity chain verifier available")
}

func websocketServerTLSConfig(transport *biztls.Transport) *tls.Config {
	return transport.WebsocketServerTLSConfig()
}

func websocketClientTLSConfig(transport *biztls.Transport) *tls.Config {
	return transport.WebsocketClientTLSConfig()
}

func waitForSignal(ctx context.Context, host libp2phost.Host, runtime *nodeRuntime, configPath string, reload <-chan os.Signal) error {
	usr1 := newDumpSignalCh()
	for {
		select {
		case <-ctx.Done():
			log.WithField("peerid", host.ID().String()).Info("pnet stopping")
			return nil
		case <-usr1:
			dumpPeerStatusToStderr(runtime)
		case <-reload:
			cfg, err := config.Load(configPath)
			if err == nil {
				err = runtime.paths.configure(cfg.P2P.PathOptimization)
			}
			if err != nil {
				log.WithError(err).Warn("pnet path optimization reload rejected")
			} else {
				log.Info("pnet path optimization settings reloaded")
			}
		}
	}
}

// initLogger configures logrus according to LogConfig.
// When cfg.File is non-empty, log output goes exclusively to the rotating file;
// stderr is not written to avoid filling the Docker json-file / journald buffer.
// When cfg.File is empty, only stderr is used.
func initLogger(cfg config.LogConfig) {
	// Parse level (default: info).
	lvl := log.InfoLevel
	if cfg.Level != "" {
		if parsed, err := log.ParseLevel(cfg.Level); err == nil {
			lvl = parsed
		}
	}
	log.SetLevel(lvl)
	log.SetFormatter(&log.TextFormatter{FullTimestamp: true})

	if cfg.File == "" {
		log.SetOutput(os.Stderr)
		return
	}

	maxSize := cfg.MaxSizeMB
	if maxSize <= 0 {
		maxSize = 100
	}
	maxBackups := cfg.MaxBackups
	if maxBackups <= 0 {
		maxBackups = 7
	}
	maxAge := cfg.MaxAgeDays
	if maxAge <= 0 {
		maxAge = 30
	}
	roller := &lumberjack.Logger{
		Filename:   cfg.File,
		MaxSize:    maxSize,
		MaxBackups: maxBackups,
		MaxAge:     maxAge,
		Compress:   cfg.Compress,
	}
	// Only write to the rotating file; do NOT mirror to stderr.
	// Docker json-file / journald captures stderr without rotation,
	// and duplicating logs there would silently fill disk.
	log.SetOutput(roller)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
