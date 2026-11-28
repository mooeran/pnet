package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pnet/config"
	"pnet/configmerge"
	"pnet/pki"
	"pnet/relaysvc"
	"pnet/tunnel"
	"pnet/vpn"

	"github.com/libp2p/go-libp2p/core/network"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	relayclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"
)

type stubDirectionConn struct {
	network.Conn
	dir    network.Direction
	remote libp2ppeer.ID
}

func (c stubDirectionConn) Stat() network.ConnStats {
	return network.ConnStats{Stats: network.Stats{Direction: c.dir}}
}

func (c stubDirectionConn) RemotePeer() libp2ppeer.ID {
	return c.remote
}

func (stubDirectionConn) As(any) bool {
	return false
}

func TestACLOutboundNotSelfBlockedAndInboundEnforced(t *testing.T) {
	revocations := pki.NewCRLSet()
	rt := &nodeRuntime{
		cfg:         &config.Config{},
		identity:    pki.Identity{PeerName: "corp_temp", Groups: []string{"temp"}},
		revocations: revocations,
		policy: config.PolicyConfig{
			DeniedPeerNames: []string{"denied-node"},
		},
		verifiedPeers: staticVerifiedIdentityProvider{
			"peer-center": {PeerName: "center", Groups: []string{"ops"}, Serial: "100"},
			"peer-denied": {PeerName: "denied-node", Groups: []string{"temp"}, Serial: "101"},
		},
	}

	// Outbound to cross-group peer MUST NOT be self-blocked.
	outConn := stubDirectionConn{dir: network.DirOutbound, remote: "peer-center"}
	if _, _, err := rt.verifyConnectedPeerIdentity(outConn, "peer-center"); err != nil {
		t.Fatalf("outbound dial to cross-group peer should not be self-blocked: %v", err)
	}

	// Outbound to denied peer MUST still be rejected by authorizePeerBase.
	outDenied := stubDirectionConn{dir: network.DirOutbound, remote: "peer-denied"}
	if _, _, err := rt.verifyConnectedPeerIdentity(outDenied, "peer-denied"); err == nil {
		t.Fatal("outbound dial to policy-denied peer should be rejected")
	}

	// Inbound from cross-group peer MUST be rejected when no ACL is configured.
	inConn := stubDirectionConn{dir: network.DirInbound, remote: "peer-center"}
	if _, _, err := rt.verifyConnectedPeerIdentity(inConn, "peer-center"); err == nil {
		t.Fatal("inbound connection from cross-group peer should be rejected without ACL")
	}

	// Inbound from cross-group peer succeeds once ACL grants it.
	rt.acl = &config.ACLConfig{
		DefaultPolicy: config.ACLDefaultSameGroup,
		ACLs: []config.ACLRule{
			{Action: "accept", Src: []string{"peer:center"}, Dst: []string{"peer:corp_temp:control"}},
		},
	}
	if _, _, err := rt.verifyConnectedPeerIdentity(inConn, "peer-center"); err != nil {
		t.Fatalf("inbound connection should succeed when permitted by ACL: %v", err)
	}
}

func TestACLLoadedAtStartupAndRejectsSymlink(t *testing.T) {
	cfgDir := t.TempDir()
	aclYAML := `
default_policy: same-group
acls:
  - action: accept
    src: ["peer:corp_temp"]
    dst: ["peer:center:control"]
`
	if err := os.WriteFile(filepath.Join(cfgDir, aclFileName), []byte(aclYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		P2P: config.P2PConfig{
			ConfigDir: cfgDir,
		},
	}
	rt := newNodeRuntime(cfg, nil, pki.Identity{
		PeerName: "center",
		Groups:   []string{"ops"},
		Roles:    []string{"config-admin"},
	}, nil)

	if rt.currentACL() == nil {
		t.Fatal("expected _acl.yml to be loaded at startup for config-admin")
	}
	if err := rt.authorizeInboundConnection(pki.Identity{PeerName: "corp_temp", Groups: []string{"temp"}}); err != nil {
		t.Fatalf("expected startup ACL to permit corp_temp: %v", err)
	}
	// Local cfg.P2P.ACL must remain nil so deleting _acl.yml cleanly reverts to nil.
	if rt.cfg.P2P.ACL != nil {
		t.Fatal("startup _acl.yml load must not mutate local cfg.P2P.ACL")
	}

	// Symlink _acl.yml must be rejected.
	outside := filepath.Join(t.TempDir(), "outside.yml")
	if err := os.WriteFile(outside, []byte("default_policy: deny\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symDir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(symDir, aclFileName)); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	if _, err := loadACLFile(symDir); err == nil {
		t.Fatal("loadACLFile should reject symlink _acl.yml")
	}
}

func TestACLBuildSupplementChangedTargetsAndConfigAccess(t *testing.T) {
	cfgDir := t.TempDir()
	aclYAML := `
default_policy: same-group
acls:
  - action: accept
    src: ["peer:corp_temp"]
    dst: ["peer:center:control"]
`
	if err := os.WriteFile(filepath.Join(cfgDir, aclFileName), []byte(aclYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "web-01.yml"), []byte("socks5:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rt := newNodeRuntime(&config.Config{
		P2P: config.P2PConfig{ConfigDir: cfgDir},
	}, nil, pki.Identity{
		PeerName: "center",
		Groups:   []string{"ops"},
		Roles:    []string{"config-admin"},
	}, staticVerifiedIdentityProvider{
		"pid-temp":  {PeerName: "corp_temp", Groups: []string{"temp"}},
		"pid-admin": {PeerName: "admin-peer", Groups: []string{"other"}, Roles: []string{"config-admin"}},
	})

	// Fresh node without corp_temp.yml must still receive _acl.yml in supplement.
	supp, err := rt.buildConfigSupplement("corp_temp")
	if err != nil {
		t.Fatalf("buildConfigSupplement: %v", err)
	}
	if supp.P2P.ACL == nil || len(supp.P2P.ACL.ACLs) != 1 {
		t.Fatalf("expected _acl.yml in supplement for peer without per-node yml, got %+v", supp.P2P.ACL)
	}

	gm := &memberSyncManager{
		runtime:         rt,
		regCache:        map[string]SignedRegistryRecord{"corp_temp": {Record: RegistryRecord{PeerName: "corp_temp"}}},
		cfgFileState:    make(map[string]configFileState),
		cfgPublishedSum: make(map[string][32]byte),
	}

	// Self-access to own config must always be allowed (even before regCache cert lookup / across groups).
	if !gm.canPeerAccessConfig("pid-temp", "corp_temp") {
		t.Fatal("peer must always be allowed to fetch its own ECIES-encrypted config")
	}
	if !gm.canPeerAccessConfig("pid-admin", "web-01") {
		t.Fatal("config-admin must be allowed to access target config")
	}

	// changedConfigTargets must include all known targets when _acl.yml is added, and NEVER "_acl".
	targets, err := gm.changedConfigTargets()
	if err != nil {
		t.Fatalf("changedConfigTargets: %v", err)
	}
	seen := make(map[string]bool)
	for _, target := range targets {
		seen[target] = true
		if target == "_acl" {
			t.Fatal("changedConfigTargets must not treat _acl.yml as a peername")
		}
	}
	for _, want := range []string{"center", "corp_temp", "web-01"} {
		if !seen[want] {
			t.Fatalf("changedConfigTargets missing %q in %v", want, targets)
		}
	}

	// No changes -> empty targets.
	targets2, err := gm.changedConfigTargets()
	if err != nil {
		t.Fatalf("changedConfigTargets second call: %v", err)
	}
	if len(targets2) != 0 {
		t.Fatalf("expected no changed targets on unchanged scan, got %v", targets2)
	}

	// Deleting _acl.yml triggers change across all known targets.
	if err := os.Remove(filepath.Join(cfgDir, aclFileName)); err != nil {
		t.Fatal(err)
	}
	targets3, err := gm.changedConfigTargets()
	if err != nil {
		t.Fatalf("changedConfigTargets after delete: %v", err)
	}
	if len(targets3) < 3 {
		t.Fatalf("expected all known targets after _acl.yml delete, got %v", targets3)
	}
}

func startLocalEchoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func startACLTestNode(t *testing.T, ctx context.Context, caCert, certFile, keyFile, configDir, configSyncPeer string, bootAddrs []string, resources []config.ResourceConfig) (*nodeRuntime, *tunnel.Service, libp2ppeer.AddrInfo) {
	t.Helper()
	obfsOff := false
	cfg := &config.Config{
		P2P: config.P2PConfig{
			BootAddrs:      bootAddrs,
			ConfigSyncPeer: configSyncPeer,
			CAFiles:        []string{caCert},
			NodeCertFile:   certFile,
			NodeKeyFile:    keyFile,
			ListenAddrs:    []string{"/ip4/127.0.0.1/tcp/0"},
			ConfigDir:      configDir,
			Obfs:           &obfsOff,
		},
		Resources: resources,
	}
	verifyResult, err := pki.VerifyCertificate(pki.VerifyOptions{
		CertFile: certFile,
		CAFiles:  cfg.P2P.CAFiles,
		KeyFile:  keyFile,
	})
	if err != nil {
		t.Fatalf("verify cert %s: %v", certFile, err)
	}
	privKey, err := pki.Libp2pPrivateKeyFromFile(keyFile)
	if err != nil {
		t.Fatalf("load key %s: %v", keyFile, err)
	}
	sec, err := newHostSecurity(cfg, privKey)
	if err != nil {
		t.Fatalf("newHostSecurity: %v", err)
	}
	h, vp, err := newHostWithSecurity(cfg, privKey, sec)
	if err != nil {
		t.Fatalf("newHostWithSecurity: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })

	rt := newNodeRuntime(cfg, h, verifyResult.Identity, vp)
	rt.localCerts = sec.certs
	rt.revocations = sec.revocations
	sec.setInboundChecker(rt.allowUpgradedInboundConn)
	tsvc := tunnel.New(h, cfg.Resources, func(id libp2ppeer.ID) (pki.Identity, bool) {
		return vp.VerifiedIdentity(id)
	})
	tsvc.SetAuthorizer(rt.authorizeInboundResource)
	rt.tunnelSvc = tsvc

	if err := rt.start(ctx); err != nil {
		t.Fatalf("runtime.start(%s): %v", verifyResult.Identity.PeerName, err)
	}

	var tcpAddrs []ma.Multiaddr
	for _, a := range h.Addrs() {
		if strings.Contains(a.String(), "/tcp/") {
			tcpAddrs = append(tcpAddrs, a)
		}
	}
	return rt, tsvc, libp2ppeer.AddrInfo{ID: h.ID(), Addrs: tcpAddrs}
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestACLMultiNodeReceiverEnforcedIntegration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "acl-test-ca", nil, 1, -1); err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	centerCert := filepath.Join(dir, "center.crt")
	centerKey := filepath.Join(dir, "center.key")
	if _, err := pki.IssueNodeCert(centerKey, centerCert, "center", []string{"ops"}, caCert, caKey, 1, []string{"config-admin"}); err != nil {
		t.Fatalf("issue center cert: %v", err)
	}
	tempCert := filepath.Join(dir, "corp_temp.crt")
	tempKey := filepath.Join(dir, "corp_temp.key")
	if _, err := pki.IssueNodeCert(tempKey, tempCert, "corp_temp", []string{"temp"}, caCert, caKey, 1, nil); err != nil {
		t.Fatalf("issue corp_temp cert: %v", err)
	}

	centerEchoAddr := startLocalEchoTCP(t)
	tempEchoAddr := startLocalEchoTCP(t)

	cfgDir := filepath.Join(dir, "config_dir")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}

	centerRT, _, centerInfo := startACLTestNode(t, ctx, caCert, centerCert, centerKey, cfgDir, "", nil, []config.ResourceConfig{
		{Name: "center-api", Type: "tcp", Target: centerEchoAddr},
	})
	tempRT, _, tempInfo := startACLTestNode(t, ctx, caCert, tempCert, tempKey, "", "center", nil, []config.ResourceConfig{
		{Name: "temp-api", Type: "tcp", Target: tempEchoAddr},
	})

	// Phase 1: Without _acl.yml, center rejects cross-group inbound connection from corp_temp.
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	_ = tempRT.host.Connect(dialCtx, centerInfo)
	dialCancel()
	waitUntil(t, 4*time.Second, "center to reject cross-group corp_temp without _acl.yml", func() bool {
		return centerRT.host.Network().Connectedness(tempInfo.ID) != network.Connected
	})

	// Phase 2: Write _acl.yml granting ONLY peer:corp_temp -> peer:center:control (NO corp_temp.yml!).
	aclControlOnly := `
default_policy: same-group
acls:
  - action: accept
    src: ["peer:corp_temp"]
    dst: ["peer:center:control"]
`
	if err := os.WriteFile(filepath.Join(cfgDir, aclFileName), []byte(aclControlOnly), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := centerRT.memberSyncMgr.publishChangedConfigs(ctx); err != nil {
		t.Fatalf("center publishChangedConfigs (control only): %v", err)
	}
	if centerRT.currentACL() == nil {
		t.Fatal("center did not load updated _acl.yml locally")
	}

	dialCtx2, dialCancel2 := context.WithTimeout(ctx, 5*time.Second)
	if err := tempRT.host.Connect(dialCtx2, centerInfo); err != nil {
		dialCancel2()
		t.Fatalf("corp_temp connect to center after _acl.yml failed: %v", err)
	}
	dialCancel2()
	if err := tempRT.bootstrapBootPeer(ctx, centerInfo.ID); err != nil {
		t.Fatalf("corp_temp bootstrapBootPeer failed: %v", err)
	}
	tempRT.memberSyncMgr.announceSelf(ctx, true)

	// corp_temp MUST receive _acl.yml via member-sync even without corp_temp.yml!
	waitUntil(t, 6*time.Second, "corp_temp to receive _acl.yml without corp_temp.yml", func() bool {
		acl := tempRT.currentACL()
		return acl != nil && len(acl.ACLs) == 1
	})

	// Phase 3: Directional tunnel enforcement on reused connection.
	// 3a: corp_temp (only has :control) MUST NOT be able to dial center's center-api.
	tunCtx1, tunCancel1 := context.WithTimeout(ctx, 3*time.Second)
	conn1, err := tunnel.Dial(tunCtx1, tempRT.host, centerInfo, "center", "center-api")
	tunCancel1()
	if err == nil {
		_ = conn1.Close()
		t.Fatal("corp_temp with only :control should NOT be allowed to dial center-api")
	}

	// 3b: center MUST NOT be able to reverse-dial corp_temp's temp-api over the reused connection!
	tunCtx2, tunCancel2 := context.WithTimeout(ctx, 3*time.Second)
	conn2, err := tunnel.Dial(tunCtx2, centerRT.host, tempInfo, "corp_temp", "temp-api")
	tunCancel2()
	if err == nil {
		_ = conn2.Close()
		t.Fatal("center should NOT be able to reverse-dial corp_temp's temp-api over reused connection")
	}

	// 3c: Grant corp_temp -> center:center-api in _acl.yml and verify directional access works.
	aclWithAPI := `
default_policy: same-group
acls:
  - action: accept
    src: ["peer:corp_temp"]
    dst: ["peer:center:control", "peer:center:center-api"]
`
	if err := os.WriteFile(filepath.Join(cfgDir, aclFileName), []byte(aclWithAPI), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := centerRT.memberSyncMgr.publishChangedConfigs(ctx); err != nil {
		t.Fatalf("center publishChangedConfigs (with api): %v", err)
	}
	tunCtx3, tunCancel3 := context.WithTimeout(ctx, 3*time.Second)
	conn3, err := tunnel.Dial(tunCtx3, tempRT.host, centerInfo, "center", "center-api")
	tunCancel3()
	if err != nil {
		t.Fatalf("corp_temp dial center-api after grant failed: %v", err)
	}
	if _, err := conn3.Write([]byte("hello-acl")); err != nil {
		_ = conn3.Close()
		t.Fatalf("write tunnel: %v", err)
	}
	buf := make([]byte, len("hello-acl"))
	if _, err := io.ReadFull(conn3, buf); err != nil {
		_ = conn3.Close()
		t.Fatalf("read tunnel echo: %v", err)
	}
	_ = conn3.Close()
	if string(buf) != "hello-acl" {
		t.Fatalf("echo = %q, want hello-acl", string(buf))
	}

	// Reverse direction (center -> corp_temp:temp-api) must STILL be rejected!
	tunCtx4, tunCancel4 := context.WithTimeout(ctx, 3*time.Second)
	conn4, err := tunnel.Dial(tunCtx4, centerRT.host, tempInfo, "corp_temp", "temp-api")
	tunCancel4()
	if err == nil {
		_ = conn4.Close()
		t.Fatal("center must STILL not be able to reverse-dial temp-api")
	}

	// Phase 4: Hot removal of rule in _acl.yml immediately disconnects corp_temp via enforcePolicy.
	aclRemoved := "default_policy: same-group\nacls: []\n"
	if err := os.WriteFile(filepath.Join(cfgDir, aclFileName), []byte(aclRemoved), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := centerRT.memberSyncMgr.publishChangedConfigs(ctx); err != nil {
		t.Fatalf("center publishChangedConfigs (removed rule): %v", err)
	}
	waitUntil(t, 4*time.Second, "center to disconnect corp_temp after rule removal", func() bool {
		return centerRT.host.Network().Connectedness(tempInfo.ID) != network.Connected
	})

	// Phase 5: Re-grant, reconnect, then DELETE _acl.yml -> cleanly reverts to nil (same-group fallback) and disconnects corp_temp.
	if err := os.WriteFile(filepath.Join(cfgDir, aclFileName), []byte(aclControlOnly), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := centerRT.memberSyncMgr.publishChangedConfigs(ctx); err != nil {
		t.Fatalf("center publishChangedConfigs (re-grant): %v", err)
	}
	dialCtx3, dialCancel3 := context.WithTimeout(ctx, 5*time.Second)
	if err := tempRT.host.Connect(dialCtx3, centerInfo); err != nil {
		dialCancel3()
		t.Fatalf("corp_temp reconnect after re-grant failed: %v", err)
	}
	dialCancel3()
	waitUntil(t, 4*time.Second, "center connected to corp_temp", func() bool {
		return centerRT.host.Network().Connectedness(tempInfo.ID) == network.Connected
	})

	if err := os.Remove(filepath.Join(cfgDir, aclFileName)); err != nil {
		t.Fatal(err)
	}
	if err := centerRT.memberSyncMgr.publishChangedConfigs(ctx); err != nil {
		t.Fatalf("center publishChangedConfigs (delete _acl.yml): %v", err)
	}
	if centerRT.currentACL() != nil {
		t.Fatalf("expected center ACL to revert to nil after deleting _acl.yml, got %+v", centerRT.currentACL())
	}
	waitUntil(t, 4*time.Second, "center to disconnect corp_temp after deleting _acl.yml", func() bool {
		return centerRT.host.Network().Connectedness(tempInfo.ID) != network.Connected
	})
}

func TestACLFailClosedOnCorruptFileAndInvalidRemoteEnvelope(t *testing.T) {
	ctx := context.Background()
	cfgDir := t.TempDir()
	validACL := `
default_policy: deny
acls:
  - action: accept
    src: ["peer:corp_temp"]
    dst: ["peer:center:control"]
`
	if err := os.WriteFile(filepath.Join(cfgDir, aclFileName), []byte(validACL), 0o600); err != nil {
		t.Fatal(err)
	}
	rt := newNodeRuntime(&config.Config{
		P2P: config.P2PConfig{ConfigDir: cfgDir},
	}, nil, pki.Identity{
		PeerName: "center",
		Groups:   []string{"ops"},
		Roles:    []string{"config-admin"},
	}, nil)
	if rt.currentACL() == nil || rt.currentACL().DefaultPolicyValue() != config.ACLDefaultDeny {
		t.Fatalf("expected valid initial ACL, got %+v", rt.currentACL())
	}

	gm := &memberSyncManager{
		runtime:         rt,
		cfgPublishedSum: make(map[string][32]byte),
		cfgCache:        make(map[string]*ConfigEnvelope),
		regCache:        make(map[string]SignedRegistryRecord),
	}

	// Corrupt _acl.yml -> buildConfigSupplement & publishTargetConfigIfChanged MUST fail closed
	// and preserve the last known-good ACL (never wipe rt.acl to nil!).
	if err := os.WriteFile(filepath.Join(cfgDir, aclFileName), []byte("default_policy: broken_mode\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.buildConfigSupplement("center"); err == nil {
		t.Fatal("buildConfigSupplement should fail on corrupt _acl.yml")
	}
	if err := gm.publishTargetConfigIfChanged(ctx, "center"); err == nil {
		t.Fatal("publishTargetConfigIfChanged should fail on corrupt _acl.yml")
	}
	if rt.currentACL() == nil || rt.currentACL().DefaultPolicyValue() != config.ACLDefaultDeny {
		t.Fatalf("corrupt _acl.yml must preserve last known-good ACL, got %+v", rt.currentACL())
	}

	// Invalid remote ACL in applyConfigEnvelope MUST be rejected without altering rt.acl.
	_, targetPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, x25519Pub, err := pki.DeriveX25519FromEd25519(targetPriv)
	if err != nil {
		t.Fatal(err)
	}
	badRemoteYAML := []byte("p2p:\n  acl:\n    default_policy: bogus\n")
	blob, err := pki.ECIESEncrypt(x25519Pub[:], badRemoteYAML)
	if err != nil {
		t.Fatal(err)
	}
	gm.privKey = targetPriv
	gm.applyConfigEnvelope(ctx, &ConfigEnvelope{
		IssuerPeerName: "center",
		TargetPeerName: "center",
		EncryptedBlob:  blob,
	})
	if rt.currentACL() == nil || rt.currentACL().DefaultPolicyValue() != config.ACLDefaultDeny {
		t.Fatalf("invalid remote ACL envelope must be rejected, got %+v", rt.currentACL())
	}
}

func TestACLUpdateDoesNotRestartProxyManager(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Pick an unused local TCP port for ftun listener.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ftunListen := probe.Addr().String()
	_ = probe.Close()

	baseCfg := &config.Config{
		Ftun: []config.FtunConfig{
			{Listen: ftunListen, Target: "127.0.0.1:9"},
		},
	}
	rt := newNodeRuntime(baseCfg, nil, pki.Identity{
		PeerName: "node-1",
		Groups:   []string{"ops"},
	}, nil)
	pm := newProxyManager(ctx, rt, "")
	defer pm.Close()
	rt.proxyMgr = pm

	if err := pm.Update(rt.currentMergedConfig()); err != nil {
		t.Fatalf("initial proxyMgr.Update: %v", err)
	}
	pm.mu.Lock()
	initialFtun := pm.ftun
	pm.mu.Unlock()
	if initialFtun == nil {
		t.Fatal("expected ftun service started")
	}

	// Apply an ACL-only change: rt.acl must update, while proxyMgr.ftun MUST NOT restart.
	aclCfg := &config.ACLConfig{
		DefaultPolicy: config.ACLDefaultDeny,
		ACLs: []config.ACLRule{
			{Action: "accept", Src: []string{"group:ops"}, Dst: []string{"*:control"}},
		},
	}
	mergedWithACL := configmerge.Merge(baseCfg, &config.Config{
		P2P: config.P2PConfig{ACL: aclCfg},
	})
	rt.applyMergedConfig(ctx, mergedWithACL, "test-acl-only")

	if rt.currentACL() == nil || rt.currentACL().DefaultPolicyValue() != config.ACLDefaultDeny {
		t.Fatalf("ACL was not hot-applied: %+v", rt.currentACL())
	}
	pm.mu.Lock()
	afterFtun := pm.ftun
	pm.mu.Unlock()
	if afterFtun != initialFtun {
		t.Fatal("ACL-only change must NOT restart proxyManager services")
	}

	// Clearing ACL back to nil must ALSO not restart proxyManager.
	mergedCleared := configmerge.Merge(baseCfg, &config.Config{})
	rt.applyMergedConfig(ctx, mergedCleared, "test-acl-clear")
	if rt.currentACL() != nil {
		t.Fatalf("expected ACL cleared to nil, got %+v", rt.currentACL())
	}
	pm.mu.Lock()
	afterClearFtun := pm.ftun
	pm.mu.Unlock()
	if afterClearFtun != initialFtun {
		t.Fatal("clearing ACL must NOT restart proxyManager services")
	}
}

func TestACLControlPlaneEnforcementAndEnumerationProtection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "acl-ctrl-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	centerCert := filepath.Join(dir, "center.crt")
	centerKey := filepath.Join(dir, "center.key")
	if _, err := pki.IssueNodeCert(centerKey, centerCert, "center", []string{"ops"}, caCert, caKey, 1, []string{"config-admin"}); err != nil {
		t.Fatal(err)
	}
	resPeerCert := filepath.Join(dir, "res_only.crt")
	resPeerKey := filepath.Join(dir, "res_only.key")
	if _, err := pki.IssueNodeCert(resPeerKey, resPeerCert, "res_only", []string{"ext"}, caCert, caKey, 1, nil); err != nil {
		t.Fatal(err)
	}
	ctrlPeerCert := filepath.Join(dir, "ctrl_peer.crt")
	ctrlPeerKey := filepath.Join(dir, "ctrl_peer.key")
	if _, err := pki.IssueNodeCert(ctrlPeerKey, ctrlPeerCert, "ctrl_peer", []string{"ext2"}, caCert, caKey, 1, nil); err != nil {
		t.Fatal(err)
	}
	ctrlPeer2Cert := filepath.Join(dir, "ctrl_peer2.crt")
	ctrlPeer2Key := filepath.Join(dir, "ctrl_peer2.key")
	if _, err := pki.IssueNodeCert(ctrlPeer2Key, ctrlPeer2Cert, "ctrl_peer2", []string{"ops"}, caCert, caKey, 1, nil); err != nil {
		t.Fatal(err)
	}

	cfgDir := filepath.Join(dir, "config_dir")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aclYAML := `
default_policy: same-group
acls:
  - action: accept
    src: ["peer:res_only"]
    dst: ["peer:center:web-api"]
  - action: accept
    src: ["peer:ctrl_peer"]
    dst: ["peer:center:control"]
`
	if err := os.WriteFile(filepath.Join(cfgDir, aclFileName), []byte(aclYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	echoAddr := startLocalEchoTCP(t)
	centerRT, _, centerInfo := startACLTestNode(t, ctx, caCert, centerCert, centerKey, cfgDir, "", nil, []config.ResourceConfig{
		{Name: "web-api", Type: "tcp", Target: echoAddr},
	})
	relaySrv, err := relaysvc.StartWithACL(centerRT.host, config.RelayServiceConfig{Enabled: true}, centerRT.relayACLFilter())
	if err != nil {
		t.Fatalf("relaysvc.StartWithACL: %v", err)
	}
	if relaySrv != nil {
		t.Cleanup(func() { _ = relaySrv.Close() })
	}

	resRT, _, resInfo := startACLTestNode(t, ctx, caCert, resPeerCert, resPeerKey, "", "", nil, nil)

	// res_only connects to center (allowed by web-api).
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	if err := resRT.host.Connect(dialCtx, centerInfo); err != nil {
		dialCancel()
		t.Fatalf("res_only connect to center failed: %v", err)
	}
	dialCancel()

	// 1. res_only CAN dial web-api.
	tunCtx, tunCancel := context.WithTimeout(ctx, 3*time.Second)
	conn, err := tunnel.Dial(tunCtx, resRT.host, centerInfo, "center", "web-api")
	tunCancel()
	if err != nil {
		t.Fatalf("res_only dial web-api failed: %v", err)
	}
	_ = conn.Close()

	// 2. Enumeration oracle check: probing a nonexistent resource returns access denied, NOT "not found".
	enumCtx, enumCancel := context.WithTimeout(ctx, 3*time.Second)
	enumConn, enumErr := tunnel.Dial(enumCtx, resRT.host, centerInfo, "center", "nonexistent-secret-svc")
	enumCancel()
	if enumErr == nil {
		_ = enumConn.Close()
		t.Fatal("expected nonexistent unauthorized resource to be rejected")
	}
	if strings.Contains(strings.ToLower(enumErr.Error()), "not found") {
		t.Fatalf("unauthorized probe leaked 'not found' oracle: %v", enumErr)
	}

	// 3. res_only (no :control) MUST NOT be able to invoke member-sync.
	syncCtx, syncCancel := context.WithTimeout(ctx, 3*time.Second)
	_, syncErr := resRT.memberSyncMgr.requestMemberSummary(syncCtx, centerInfo.ID)
	syncCancel()
	if syncErr == nil {
		t.Fatal("resource-only peer without :control should NOT be able to call member-sync")
	}

	// 4. res_only (no :control) MUST NOT be able to invoke resolve.
	resCtx, resCancel := context.WithTimeout(ctx, 3*time.Second)
	resResp, resErr := resRT.sendResolveRequest(resCtx, centerInfo.ID, centerInfo.Addrs, "center", 1)
	resCancel()
	if resErr == nil && resResp.Found {
		t.Fatalf("resource-only peer without :control should NOT resolve peers, got %+v", resResp)
	}

	// 5. res_only (no :control) MUST NOT be allowed to reserve or connect through relaysvc.
	relayCtx, relayCancel := context.WithTimeout(ctx, 3*time.Second)
	_, relayErr := relayclient.Reserve(relayCtx, resRT.host, centerInfo)
	relayCancel()
	if relayErr == nil {
		t.Fatal("resource-only peer without :control should NOT be allowed relay reservation")
	}
	aclFilter := centerRT.relayACLFilter()
	if aclFilter.AllowReserve(resInfo.ID, nil) || aclFilter.AllowConnect(resInfo.ID, nil, centerInfo.ID) {
		t.Fatal("relayACLFilter must reject peer lacking :control")
	}

	// 6. Fresh peer with :control and configured boot_addr / config_sync_peer bootstraps cleanly.
	bootAddrStr, err := addrInfoStrings(centerInfo.ID, centerInfo.Addrs)
	if err != nil || len(bootAddrStr) == 0 {
		t.Fatalf("addrInfoStrings: %v", err)
	}
	ctrlRT, _, ctrlInfo := startACLTestNode(t, ctx, caCert, ctrlPeerCert, ctrlPeerKey, "", "center", bootAddrStr[:1], nil)
	waitUntil(t, 6*time.Second, "ctrl_peer to receive _acl.yml over boot_addr bootstrap", func() bool {
		return ctrlRT.currentACL() != nil
	})
	ctrl2RT, _, ctrl2Info := startACLTestNode(t, ctx, caCert, ctrlPeer2Cert, ctrlPeer2Key, "", "center", bootAddrStr[:1], nil)
	waitUntil(t, 6*time.Second, "ctrl_peer2 to connect to center", func() bool {
		return centerRT.host.Network().Connectedness(ctrl2Info.ID) == network.Connected
	})
	_ = ctrl2RT

	if !aclFilter.AllowReserve(ctrlInfo.ID, nil) {
		t.Fatal("relayACLFilter should allow reserve for peer with :control")
	}
	if !aclFilter.AllowConnect(ctrlInfo.ID, nil, ctrl2Info.ID) {
		t.Fatal("relayACLFilter should allow connect when both src and dest have :control")
	}
	if aclFilter.AllowConnect(resInfo.ID, nil, ctrl2Info.ID) {
		t.Fatal("relayACLFilter must reject connect when src lacks :control")
	}
	if aclFilter.AllowConnect(ctrlInfo.ID, nil, resInfo.ID) {
		t.Fatal("relayACLFilter must reject connect when dest lacks :control")
	}
	resCtx2, resCancel2 := context.WithTimeout(ctx, 3*time.Second)
	resResp2, resErr2 := ctrlRT.sendResolveRequest(resCtx2, centerInfo.ID, centerInfo.Addrs, "center", 1)
	resCancel2()
	if resErr2 != nil || !resResp2.Found {
		t.Fatalf("peer with :control should resolve center: err=%v resp=%+v", resErr2, resResp2)
	}
}

func TestACLHotRevocationClosesActiveTunnelStream(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if _, err := pki.GenerateCA(caCert, caKey, "acl-hot-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	centerCert := filepath.Join(dir, "center.crt")
	centerKey := filepath.Join(dir, "center.key")
	if _, err := pki.IssueNodeCert(centerKey, centerCert, "center", []string{"ops"}, caCert, caKey, 1, []string{"config-admin"}); err != nil {
		t.Fatal(err)
	}
	tempCert := filepath.Join(dir, "corp_temp.crt")
	tempKey := filepath.Join(dir, "corp_temp.key")
	if _, err := pki.IssueNodeCert(tempKey, tempCert, "corp_temp", []string{"temp"}, caCert, caKey, 1, nil); err != nil {
		t.Fatal(err)
	}

	cfgDir := filepath.Join(dir, "config_dir")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aclBoth := `
default_policy: same-group
acls:
  - action: accept
    src: ["peer:corp_temp"]
    dst: ["peer:center:control", "peer:center:live-api"]
`
	if err := os.WriteFile(filepath.Join(cfgDir, aclFileName), []byte(aclBoth), 0o600); err != nil {
		t.Fatal(err)
	}

	echoAddr := startLocalEchoTCP(t)
	centerRT, _, centerInfo := startACLTestNode(t, ctx, caCert, centerCert, centerKey, cfgDir, "", nil, []config.ResourceConfig{
		{Name: "live-api", Type: "tcp", Target: echoAddr},
	})
	tempRT, _, tempInfo := startACLTestNode(t, ctx, caCert, tempCert, tempKey, "", "center", nil, nil)

	// Open active tunnel stream while both :control and :live-api are permitted.
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	streamConn, err := tunnel.Dial(dialCtx, tempRT.host, centerInfo, "center", "live-api")
	dialCancel()
	if err != nil {
		t.Fatalf("tunnel.Dial live-api failed: %v", err)
	}
	defer streamConn.Close()

	if _, err := streamConn.Write([]byte("ping")); err != nil {
		t.Fatalf("write active tunnel: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(streamConn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("read active tunnel echo: err=%v got=%q", err, string(buf))
	}

	// Hot-revoke ONLY :live-api while keeping :control allowed!
	aclControlOnly := `
default_policy: same-group
acls:
  - action: accept
    src: ["peer:corp_temp"]
    dst: ["peer:center:control"]
`
	if err := os.WriteFile(filepath.Join(cfgDir, aclFileName), []byte(aclControlOnly), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := centerRT.memberSyncMgr.publishChangedConfigs(ctx); err != nil {
		t.Fatalf("publishChangedConfigs revoke live-api: %v", err)
	}

	// The active live tunnel stream MUST be reset promptly even though the base connection stays up!
	_ = streamConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	one := make([]byte, 1)
	if _, err := streamConn.Read(one); err == nil {
		t.Fatal("expected active tunnel stream to be closed/reset after hot capability revocation")
	}
	if centerRT.host.Network().Connectedness(tempInfo.ID) != network.Connected {
		t.Fatal("base connection should remain connected because :control is still permitted")
	}
}

func TestACLStartupFailsClosedOnCorruptACLFile(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Missing config_dir or missing _acl.yml returns nil.
	rtMissingDir := newNodeRuntime(&config.Config{
		P2P: config.P2PConfig{ConfigDir: filepath.Join(t.TempDir(), "does-not-exist")},
	}, nil, pki.Identity{PeerName: "center", Roles: []string{"config-admin"}}, nil)
	if err := rtMissingDir.loadInitialACLFromConfigDir(); err != nil {
		t.Fatalf("missing config_dir should return nil, got %v", err)
	}
	rtEmptyDir := newNodeRuntime(&config.Config{
		P2P: config.P2PConfig{ConfigDir: t.TempDir()},
	}, nil, pki.Identity{PeerName: "center", Roles: []string{"config-admin"}}, nil)
	if err := rtEmptyDir.loadInitialACLFromConfigDir(); err != nil {
		t.Fatalf("missing _acl.yml should return nil, got %v", err)
	}

	// Corrupt _acl.yml causes nodeRuntime.start() to fail closed with an error.
	corruptDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(corruptDir, aclFileName), []byte("default_policy: bogus_policy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rtCorrupt := newNodeRuntime(&config.Config{
		P2P: config.P2PConfig{ConfigDir: corruptDir},
	}, nil, pki.Identity{PeerName: "center", Roles: []string{"config-admin"}}, nil)
	if err := rtCorrupt.start(ctx); err == nil {
		t.Fatal("nodeRuntime.start() must fail closed on corrupt _acl.yml")
	}

	// Symlink _acl.yml also causes nodeRuntime.start() to fail closed.
	outside := filepath.Join(t.TempDir(), "outside.yml")
	if err := os.WriteFile(outside, []byte("default_policy: deny\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symDir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(symDir, aclFileName)); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	rtSym := newNodeRuntime(&config.Config{
		P2P: config.P2PConfig{ConfigDir: symDir},
	}, nil, pki.Identity{PeerName: "center", Roles: []string{"config-admin"}}, nil)
	if err := rtSym.start(ctx); err == nil {
		t.Fatal("nodeRuntime.start() must fail closed on symlink _acl.yml")
	}
}

func TestBuildConfigSupplementRejectsInvalidFallbackPeerACL(t *testing.T) {
	ctx := context.Background()
	cfgDir := t.TempDir()
	// No _acl.yml present; <peer>.yml contains an invalid p2p.acl block.
	badPeerYAML := `
p2p:
  acl:
    default_policy: allow-everything
`
	if err := os.WriteFile(filepath.Join(cfgDir, "center.yml"), []byte(badPeerYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	rt := newNodeRuntime(&config.Config{
		P2P: config.P2PConfig{ConfigDir: cfgDir},
	}, nil, pki.Identity{
		PeerName: "center",
		Groups:   []string{"ops"},
		Roles:    []string{"config-admin"},
	}, nil)
	// Seed a known-good ACL to verify failed publish preserves it.
	rt.policyMu.Lock()
	rt.acl = &config.ACLConfig{DefaultPolicy: config.ACLDefaultDeny}
	rt.policyMu.Unlock()

	if _, err := rt.buildConfigSupplement("center"); err == nil {
		t.Fatal("buildConfigSupplement must reject invalid fallback peerCfg.P2P.ACL")
	}

	gm := &memberSyncManager{
		runtime:         rt,
		cfgPublishedSum: make(map[string][32]byte),
		cfgCache:        make(map[string]*ConfigEnvelope),
		regCache:        make(map[string]SignedRegistryRecord),
	}
	if err := gm.publishTargetConfigIfChanged(ctx, "center"); err == nil {
		t.Fatal("publishTargetConfigIfChanged must reject invalid fallback peerCfg.P2P.ACL")
	}
	if rt.currentACL() == nil || rt.currentACL().DefaultPolicyValue() != config.ACLDefaultDeny {
		t.Fatalf("failed publish must preserve existing ACL, got %+v", rt.currentACL())
	}
}

func TestACLProxyManagerVPNServiceRace(t *testing.T) {
	pm := newProxyManager(context.Background(), nil, "")
	vs := &vpnService{}
	vs.svc.Store(&vpn.Service{})
	pm.mu.Lock()
	pm.vpn = vs
	pm.mu.Unlock()

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				pm.EnforceVPNAuthorizer()
				pm.RefreshVPNExcludes()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 50 {
			vs.close()
			pm.Close()
		}
	}()
	wg.Wait()
}
