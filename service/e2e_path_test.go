//go:build e2e

package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"pnet/config"
	"pnet/internal/p2pstream"
	"pnet/pki"
	"pnet/tunnel"
	"pnet/vpn"
	"pnet/webui"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/protocol/ping"
	ma "github.com/multiformats/go-multiaddr"
)

const fixtureWebToken = "local-path-fixture-token"

type pathFixture struct {
	t         *testing.T
	ctx       context.Context
	a, b      *nodeHandle
	baseline  peer.AddrInfo
	quic      ma.Multiaddr
	observe   chan ma.Multiaddr
	clock     atomic.Int64
	pingDelay atomic.Int64
	web       http.Handler
	caCert    string
	caKey     string
}

type pathTestNetwork struct {
	pathNetwork
	managedPingDelay atomic.Int64
	pingEOFs         atomic.Int32
}

type slowPathPing struct {
	network.Stream
	delay time.Duration
	eofs  *atomic.Int32
}

func (s slowPathPing) Read(buf []byte) (int, error) {
	time.Sleep(s.delay)
	n, err := s.Stream.Read(buf)
	if n == 0 && err == io.EOF {
		s.eofs.Add(1)
	}
	return n, err
}

func (n *pathTestNetwork) NewStreamOnConn(ctx context.Context, c network.Conn, proto protocol.ID) (network.Stream, error) {
	s, err := n.pathNetwork.NewStreamOnConn(ctx, c, proto)
	if delay := time.Duration(n.managedPingDelay.Load()); err == nil && delay > 0 && isManagedPath(c) && proto == ping.ID {
		return slowPathPing{Stream: s, delay: delay, eofs: &n.pingEOFs}, nil
	}
	return s, err
}

func newPathFixture(t *testing.T, mode string, role bool) *pathFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	t.Cleanup(cancel)
	f := &pathFixture{t: t, ctx: ctx, observe: make(chan ma.Multiaddr, 16)}
	f.clock.Store(time.Now().UnixNano())
	f.pingDelay.Store(int64(30 * time.Millisecond))
	dir := t.TempDir()
	f.caCert, f.caKey = filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if _, err := pki.GenerateCA(f.caCert, f.caKey, "local-path-test-ca", nil, 1, -1); err != nil {
		t.Fatal(err)
	}
	start := func(name string, options config.PathOptimization, listen []string, roles []string) *nodeHandle {
		t.Helper()
		key, cert := filepath.Join(dir, name+".key"), filepath.Join(dir, name+".crt")
		if _, err := pki.IssueNodeCert(key, cert, name, []string{"fixture"}, f.caCert, f.caKey, 1, roles); err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{P2P: config.P2PConfig{
			CAFiles: []string{f.caCert}, NodeCertFile: cert, NodeKeyFile: key,
			ListenAddrs: listen, PathOptimization: options,
		}, WebUI: config.WebUIConfig{Enabled: true, Token: fixtureWebToken},
			Resources: []config.ResourceConfig{{Name: "echo", Type: "tcp", Target: startEchoServer(t)}},
		}
		h := buildNodeHandle(t, cfg, projectRoot(t))
		t.Cleanup(h.close)
		if h.runtime.paths.network == nil {
			t.Skip("requires the isolated QUIC capability in the local fork")
		}
		h.runtime.paths.network = &pathTestNetwork{pathNetwork: h.runtime.paths.network}
		h.runtime.paths.now = func() time.Time { return time.Unix(0, f.clock.Load()) }
		h.runtime.revocations = pki.NewCRLSet()
		h.runtime.cfg.P2P.CRLCacheDir = t.TempDir()
		// Only this isolated fixture accepts the other loopback listener. The
		// production predicate is separately tested with no network traffic.
		h.runtime.paths.ipAllowed = func(ip netip.Addr, _ bool) bool {
			return ip == netip.MustParseAddr("127.0.0.3")
		}
		h.runtime.tunnelSvc = tunnel.New(h.runtime.streamHost, cfg.Resources, h.runtime.verifiedPeers.VerifiedIdentity)
		h.runtime.tunnelSvc.SetAuthorizer(h.runtime.authorizeInboundResource)
		h.mustStart(t, ctx)
		return h
	}
	f.b = start("path-b", config.PathOptimization{Accept: true},
		[]string{"/ip4/127.0.0.1/tcp/0/ws", "/ip4/127.0.0.3/udp/0/quic-v1"}, nil)
	roles := []string{}
	if role {
		roles = append(roles, "config-admin")
	}
	f.a = start("path-a", config.PathOptimization{Enabled: true, Mode: mode},
		[]string{"/ip4/127.0.0.1/tcp/0/ws"}, roles)
	f.quic = findFixtureAddr(t, f.b.libp2pHost.Addrs(), "quic-v1")
	f.baseline = peer.AddrInfo{ID: f.b.libp2pHost.ID(), Addrs: []ma.Multiaddr{findFixtureAddr(t, f.b.libp2pHost.Addrs(), "ws")}}
	observer := f.a.libp2pHost.Network().(interface {
		SetPathDialObserver(func(peer.ID, ma.Multiaddr, string, network.Conn))
	})
	observer.SetPathDialObserver(func(id peer.ID, addr ma.Multiaddr, stage string, c network.Conn) {
		f.a.runtime.diagnostics.noteDial(id, addr, stage, c)
		if stage == "path_started" {
			f.observe <- addr
		}
	})
	if err := f.a.libp2pHost.Connect(ctx, f.baseline); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "identified receive capability", func() bool {
		return f.a.runtime.paths.remoteSupports(f.baseline.ID)
	})

	// Slow the bound native Ping fixture using real WS and actual echo RTT.
	f.b.libp2pHost.SetStreamHandler(ping.ID, func(s network.Stream) {
		defer s.Close()
		var buf [ping.PingSize]byte
		for {
			if _, err := io.ReadFull(s, buf[:]); err != nil {
				return
			}
			time.Sleep(time.Duration(f.pingDelay.Load()))
			if _, err := s.Write(buf[:]); err != nil {
				return
			}
		}
	})
	server, err := webui.NewServer(f.a.runtime.cfg.WebUI, &webuiBackend{runtime: f.a.runtime})
	if err != nil {
		t.Fatal(err)
	}
	f.web = server.Handler()
	return f
}

func (f *pathFixture) signed(addresses []string, timestamp time.Time) SignedRegistryRecord {
	f.t.Helper()
	gm := f.b.runtime.memberSyncMgr
	_, pub, err := pki.DeriveX25519FromEd25519(gm.privKey)
	if err != nil {
		f.t.Fatal(err)
	}
	rec := RegistryRecord{PeerName: "path-b", PeerID: f.baseline.ID.String(), Addrs: addresses,
		X25519Pub: pub[:], Timestamp: gm.nextRegistryTimestamp(timestamp)}
	data, err := json.Marshal(rec)
	if err != nil {
		f.t.Fatal(err)
	}
	return SignedRegistryRecord{Record: rec, CertPEM: gm.localCertPEM(), Signature: ed25519.Sign(gm.privKey, data)}
}

func (f *pathFixture) publish(addr ma.Multiaddr, delta time.Duration) {
	f.t.Helper()
	rec := f.signed([]string{addr.String() + "/p2p/" + f.baseline.ID.String()}, time.Now().Add(delta))
	f.a.runtime.memberSyncMgr.processRegistryRecord(f.ctx, rec)
}

func (f *pathFixture) http(method, suffix string, data, out any) int {
	f.t.Helper()
	var body []byte
	if data != nil {
		body, _ = json.Marshal(data)
	}
	req := httptest.NewRequest(method, "/api/v1/nodes/path-b/"+suffix, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+fixtureWebToken)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.web.ServeHTTP(w, req)
	if out != nil && w.Code < 300 {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			f.t.Fatalf("%s %s: %v %s", method, suffix, err, w.Body)
		}
	}
	return w.Code
}

func (f *pathFixture) status() webui.PathStatusResponse {
	f.t.Helper()
	var status webui.PathStatusResponse
	if code := f.http("GET", "path-status", nil, &status); code != http.StatusOK {
		f.t.Fatalf("path status HTTP %d", code)
	}
	return status
}

func (f *pathFixture) action(action, ref string) webui.PathTask {
	f.t.Helper()
	var task webui.PathTask
	req := webui.PathActionRequest{Action: action, Ref: ref, RequestID: newPathToken()}
	if code := f.http("POST", "path-actions", req, &task); code != http.StatusAccepted {
		f.t.Fatalf("%s HTTP %d (current status %+v)", action, code, f.status())
	}
	var repeated webui.PathTask
	if code := f.http("POST", "path-actions", req, &repeated); code != http.StatusAccepted || task.ID != repeated.ID {
		f.t.Fatalf("idempotent retry HTTP %d, got %s want %s", code, repeated.ID, task.ID)
	}
	return task
}

func (f *pathFixture) finished(task webui.PathTask, want string) webui.PathTask {
	f.t.Helper()
	var got webui.PathTask
	waitUntil(f.t, 8*time.Second, "task "+task.ID+" finished", func() bool {
		var tasks []webui.PathTask
		if f.http("GET", "path-history?task_id="+task.ID, nil, &tasks) == http.StatusOK && len(tasks) == 1 {
			got = tasks[0]
		}
		return !got.FinishedAt.IsZero()
	})
	if got.Status != want {
		f.t.Fatalf("task outcome %+v, want %s", got, want)
	}
	return got
}

func (f *pathFixture) send() ma.Multiaddr {
	f.t.Helper()
	select {
	case addr := <-f.observe:
		return addr
	case <-time.After(5 * time.Second):
		f.t.Fatal("no isolated send")
		return nil
	}
}

func (f *pathFixture) noSend() {
	f.t.Helper()
	select {
	case addr := <-f.observe:
		f.t.Fatalf("unexpected isolated send to %s", addr)
	default:
	}
}

func (f *pathFixture) addQUICListener() ma.Multiaddr {
	f.t.Helper()
	if err := f.b.libp2pHost.Network().Listen(ma.StringCast("/ip4/127.0.0.3/udp/0/quic-v1")); err != nil {
		f.t.Fatal(err)
	}
	for _, addr := range f.b.libp2pHost.Network().ListenAddresses() {
		if _, _, err := config.PathEndpoint(addr); err == nil && !addr.Equal(f.quic) {
			return addr
		}
	}
	f.t.Fatal("no second isolated UDP listener")
	return nil
}

func (f *pathFixture) advance(delta time.Duration) {
	f.clock.Add(int64(delta))
	f.a.runtime.paths.tick()
}

func (f *pathFixture) dial(reverse bool) (net.Conn, network.Conn) {
	f.t.Helper()
	host, info, name := f.a.runtime.streamHost, f.baseline, "path-b"
	if reverse {
		host, info, name = f.b.runtime.streamHost, peer.AddrInfo{ID: f.a.libp2pHost.ID()}, "path-a"
	}
	stream, err := tunnel.Dial(f.ctx, host, info, name, "echo")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { stream.Close() })
	wire := stream.(interface{ Conn() network.Conn }).Conn()
	return stream, wire
}

func exchangePathFixture(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	payload := []byte("fixture data")
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(c, reply); err != nil || !bytes.Equal(payload, reply) {
		t.Fatalf("echo %q: %v", reply, err)
	}
	_ = c.SetDeadline(time.Time{})
}

func TestIsolatedPathProbeOptimizeAndDrain(t *testing.T) {
	f := newPathFixture(t, config.PathOff, true)
	f.publish(f.quic, time.Second)
	initial := f.status()
	if len(initial.Baselines) != 1 || !initial.Baselines[0].CanProbe || initial.Baselines[0].CanOptimize ||
		fmt.Sprint(initial.Baselines[0].Sources) != "[registry]" {
		t.Fatalf("initial eligibility %+v", initial)
	}
	probe := f.action("probe", initial.Baselines[0].Ref)
	if sent := f.send(); !sent.Equal(f.quic) {
		t.Fatalf("unexpected target %s", sent)
	}
	competing := webui.PathActionRequest{Action: "probe", Ref: initial.Baselines[0].Ref, RequestID: newPathToken()}
	if code := f.http("POST", "path-actions", competing, nil); code != http.StatusConflict {
		t.Fatalf("same-peer concurrent request HTTP %d", code)
	}
	waitUntil(t, 2*time.Second, "isolated connection on both peers", func() bool {
		return len(f.a.runtime.paths.network.PathConns()) == 1 && len(f.b.runtime.paths.network.PathConns()) == 1
	})
	managedA := f.a.runtime.paths.network.PathConns()[0]
	managedB := f.b.runtime.paths.network.PathConns()[0]
	ordinary, old := f.dial(false)
	reverse, oldReverse := f.dial(true)
	if isManagedPath(old) || isManagedPath(oldReverse) ||
		len(f.a.libp2pHost.Network().ConnsToPeer(f.baseline.ID)) != 1 {
		t.Fatal("probe affected native business or connection enumeration")
	}
	exchangePathFixture(t, ordinary)
	exchangePathFixture(t, reverse)
	if managedA.RemotePeer() != f.baseline.ID || managedB.RemotePeer() != f.a.libp2pHost.ID() ||
		!managedA.RemoteMultiaddr().Equal(f.quic) {
		t.Fatal("probe is not bound to the approved socket and peers")
	}
	history := f.finished(probe, "verified")
	if code := f.http("POST", "path-actions", competing, nil); code != http.StatusTooManyRequests {
		t.Fatalf("same-peer rate limit HTTP %d", code)
	}
	if len(history.CandidateMS) != 2 || len(history.CandidateMS[0]) != 3 || history.CandidateRef == "" ||
		!history.UsedAt.IsZero() || f.status().PreferredRef != "" {
		t.Fatalf("probe history %+v", history)
	}
	waitUntil(t, 2*time.Second, "probe sessions released", func() bool {
		return len(f.a.runtime.paths.network.PathConns()) == 0 && len(f.b.runtime.paths.network.PathConns()) == 0
	})

	f.advance(time.Minute + time.Second)
	current := f.status()
	if len(current.Baselines) != 1 || !current.Baselines[0].CanOptimize {
		t.Fatalf("no recent business on baseline %+v", current)
	}
	optimization := f.action("optimize", current.Baselines[0].Ref)
	_ = f.send()
	pref := f.finished(optimization, "preferred")
	if !pref.UsedAt.IsZero() || len(pref.BaselineMS) != 2 || pref.CandidateRef == history.CandidateRef {
		t.Fatalf("missing quality evidence or candidate reused: %+v vs %+v", pref, history)
	}
	next, actual := f.dial(false)
	if !isManagedPath(actual) || actual == managedA || actual == old {
		t.Fatal("new tunnel failed to use the new QUIC connection")
	}
	// The VPN entry uses this same selector before writing its ConnectRequest.
	f.b.runtime.streamHost.SetStreamHandler(vpn.ProtocolID, func(s network.Stream) {
		defer s.Close()
		var req vpn.ConnectRequest
		if json.NewDecoder(s).Decode(&req) == nil {
			_ = json.NewEncoder(s).Encode(vpn.ConnectResponse{OK: true})
		}
	})
	vpnStream, err := p2pstream.Open(f.ctx, f.a.runtime.streamHost, f.baseline, "path-b", vpn.ProtocolID)
	if err != nil || vpnStream.Conn() != actual {
		t.Fatalf("next VPN stream did not use preferred connection: %v", err)
	}
	_ = json.NewEncoder(vpnStream).Encode(vpn.ConnectRequest{ClientAddr: "192.0.2.2/24"})
	var vpnReply vpn.ConnectResponse
	if err := json.NewDecoder(vpnStream).Decode(&vpnReply); err != nil || !vpnReply.OK {
		t.Fatalf("VPN handshake over preferred connection: %+v %v", vpnReply, err)
	}
	_ = vpnStream.Close()

	stillReverse, reverseWire := f.dial(true)
	if isManagedPath(reverseWire) {
		t.Fatal("receiver assigned reverse traffic to isolated connection")
	}
	exchangePathFixture(t, stillReverse)
	exchangePathFixture(t, ordinary)
	exchangePathFixture(t, next)
	if used := f.finished(optimization, "used"); used.UsedAt.IsZero() {
		t.Fatalf("first actual path hit missing: %+v", used)
	}

	f.action("restore", f.status().RestoreRef)
	if s := f.status(); s.PreferredRef != "" || s.Draining != 1 || !s.Paused {
		t.Fatalf("restore state %+v", s)
	}
	fallback, fallbackWire := f.dial(false)
	if fallbackWire != old {
		t.Fatal("new flows should be back on the existing ordinary connection")
	}
	exchangePathFixture(t, fallback)
	exchangePathFixture(t, next)
	if err := next.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = next.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.Copy(io.Discard, next); err != nil {
		t.Fatalf("accepted flow did not finish after a half-close: %v", err)
	}
	_ = next.Close()
	waitUntil(t, 3*time.Second, "draining completed on both nodes", func() bool {
		return len(f.a.runtime.paths.network.PathConns()) == 0 && len(f.b.runtime.paths.network.PathConns()) == 0
	})
	exchangePathFixture(t, ordinary)
	f.noSend()
}

func TestIsolatedPathQualityRegressionAfterResidency(t *testing.T) {
	f := newPathFixture(t, config.PathOff, true)
	old, _ := f.dial(false)
	f.publish(f.quic, time.Second)
	job := f.action("optimize", f.status().Baselines[0].Ref)
	_ = f.send()
	f.finished(job, "preferred")
	live, selected := f.dial(false)
	if !isManagedPath(selected) {
		t.Fatal("no preferred path to review")
	}

	// Present high candidate RTT to the same bound control plane, with two
	// genuinely measured windows. Native baseline remains the existing WS.
	f.pingDelay.Store(0)
	testNet := f.a.runtime.paths.network.(*pathTestNetwork)
	testNet.managedPingDelay.Store(int64(35 * time.Millisecond))
	review := func(checks int) {
		t.Helper()
		waitUntil(t, 5*time.Second, "quality comparison", func() bool {
			m := f.a.runtime.paths
			m.mu.Lock()
			defer m.mu.Unlock()
			p := m.peers[f.baseline.ID]
			if checks == 2 {
				return p.preferred == nil && p.fallback == "quality_regression" && p.draining != nil
			}
			return p.preferred != nil && p.preferred.regressed == checks && !p.preferred.checking
		})
	}
	f.advance(pathResidency - time.Second)
	review(0)
	if got := testNet.pingEOFs.Load(); got != 1 {
		t.Fatalf("health check observed %d peer EOFs, want 1 before comparing paths", got)
	}
	f.advance(pathHealthInterval)
	review(1)
	f.advance(pathActivityWindow)
	review(2)
	exchangePathFixture(t, old)
	exchangePathFixture(t, live)
	_ = live.Close()
	waitUntil(t, 3*time.Second, "regressed path released after last flow", func() bool {
		return len(f.a.runtime.paths.network.PathConns()) == 0
	})
	f.noSend()
}

func TestIsolatedPathAutoLatestAnnouncementAndReceiverOff(t *testing.T) {
	f := newPathFixture(t, config.PathObserve, true)
	old, oldWire := f.dial(false)
	f.publish(f.quic, time.Second)
	f.advance(pathDebounce + time.Second)
	f.noSend()
	f.advance(pathDebounce + time.Second)
	if s := f.status(); s.LastReason != "ready" || s.Mode != config.PathObserve {
		t.Fatalf("observe should record eligibility, got %+v", s)
	}

	if err := f.a.runtime.paths.configure(config.PathOptimization{Enabled: true, Mode: config.PathAuto}); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Second)
	updated := f.addQUICListener()
	f.publish(updated, 2*time.Second)
	f.advance(time.Second)
	f.publish(updated, 3*time.Second) // A timestamp-only refresh cannot reset the debounce.
	f.advance(pathDebounce)
	if sent := f.send(); !sent.Equal(updated) {
		t.Fatalf("auto dialed %s, latest %s", sent, updated)
	}
	waitUntil(t, 5*time.Second, "automatic preference", func() bool { return f.status().PreferredRef != "" })
	stream, c := f.dial(false)
	if !isManagedPath(c) || !c.RemoteMultiaddr().Equal(updated) {
		t.Fatal("auto preference did not select latest UDP endpoint")
	}
	if err := f.b.runtime.paths.configure(config.PathOptimization{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 3*time.Second, "receiver stop reported and requester drains", func() bool {
		s := f.status()
		return s.LastFallback == "receiver_disabled" && s.PreferredRef == "" && s.Draining == 1
	})
	next, selected := f.dial(false)
	if selected != oldWire {
		t.Fatal("receiver pause failed to fall back")
	}
	exchangePathFixture(t, old)
	exchangePathFixture(t, stream)
	exchangePathFixture(t, next)
	_ = stream.Close()
	waitUntil(t, 3*time.Second, "receiver off releases candidate", func() bool {
		return len(f.a.runtime.paths.network.PathConns()) == 0 && len(f.b.runtime.paths.network.PathConns()) == 0
	})
	f.noSend()
}

func TestIsolatedPathRejectsUnapprovedAndChangedTargets(t *testing.T) {
	f := newPathFixture(t, config.PathOff, true)
	f.publish(f.quic, time.Second)
	s := f.status()
	if len(s.Baselines) != 1 {
		t.Fatalf("%+v", s)
	}
	ref := s.Baselines[0].Ref
	req := webui.PathActionRequest{Action: "probe", Ref: newPathToken(), RequestID: newPathToken()}
	if code := f.http("POST", "path-actions", req, nil); code != http.StatusConflict {
		t.Fatalf("forged reference HTTP %d", code)
	}
	unknown := map[string]string{"action": "probe", "ref": ref, "request_id": newPathToken(), "addr": f.quic.String()}
	if code := f.http("POST", "path-actions", unknown, nil); code != http.StatusBadRequest {
		t.Fatalf("untrusted address HTTP %d", code)
	}
	f.a.runtime.paths.mu.Lock()
	f.a.runtime.paths.routeSafe = func(config.VpnConfig, netip.Addr) bool { return false }
	f.a.runtime.paths.mu.Unlock()
	req.Ref = ref
	if code := f.http("POST", "path-actions", req, nil); code != http.StatusConflict {
		t.Fatalf("unsafe route HTTP %d", code)
	}
	f.noSend()
}

func TestIsolatedPathRequiresInitiatorRole(t *testing.T) {
	f := newPathFixture(t, config.PathAuto, false)
	old, _ := f.dial(false)
	exchangePathFixture(t, old)
	f.publish(f.quic, time.Second)
	f.advance(pathDebounce + time.Second)
	if s := f.status(); s.Reason != "denied" || len(s.Baselines) != 0 {
		t.Fatalf("unauthorized status %+v", s)
	}
	if code := f.http("POST", "path-actions",
		webui.PathActionRequest{Action: "probe", Ref: newPathToken(), RequestID: newPathToken()}, nil); code != http.StatusForbidden {
		t.Fatalf("roleless action HTTP %d", code)
	}
	f.noSend()
}

func TestIsolatedPathCancelsObsoleteCandidateAndModeOffDrains(t *testing.T) {
	f := newPathFixture(t, config.PathAuto, true)
	old, oldWire := f.dial(false)
	f.publish(f.quic, time.Second)
	f.advance(time.Second)
	f.advance(pathDebounce)
	if first := f.send(); !first.Equal(f.quic) {
		t.Fatalf("unexpected initial candidate %s", first)
	}
	updated := f.addQUICListener()
	f.publish(updated, 2*time.Second)
	waitUntil(t, 4*time.Second, "stale candidate job cancelled", func() bool {
		s := f.status()
		return s.LastReason == "backoff" && s.PreferredRef == "" &&
			len(f.a.runtime.paths.network.PathConns()) == 0
	})
	f.noSend()
	f.advance(time.Minute + time.Second)
	f.advance(pathDebounce)
	if last := f.send(); !last.Equal(updated) {
		t.Fatalf("retried obsolete address %s", last)
	}
	waitUntil(t, 5*time.Second, "new automatic preference", func() bool { return f.status().PreferredRef != "" })
	newFlow, wire := f.dial(false)
	if !isManagedPath(wire) {
		t.Fatal("no automatic hit")
	}
	if err := f.a.runtime.paths.configure(config.PathOptimization{Enabled: true, Mode: config.PathOff}); err != nil {
		t.Fatal(err)
	}
	if s := f.status(); s.Mode != config.PathOff || s.PreferredRef != "" || s.Draining != 1 {
		t.Fatalf("mode off status %+v", s)
	}
	next, ordinary := f.dial(false)
	if ordinary != oldWire {
		t.Fatal("mode off continued to select a managed connection")
	}
	exchangePathFixture(t, old)
	exchangePathFixture(t, newFlow)
	exchangePathFixture(t, next)
	_ = newFlow.Close()
	waitUntil(t, 3*time.Second, "auto connection drained", func() bool {
		return len(f.a.runtime.paths.network.PathConns()) == 0
	})
	f.advance(2 * time.Minute)
	f.noSend()
}

func TestIsolatedPathReceiverControlAndRevocation(t *testing.T) {
	t.Run("control required", func(t *testing.T) {
		f := newPathFixture(t, config.PathOff, true)
		f.b.runtime.policyMu.Lock()
		f.b.runtime.acl = &config.ACLConfig{DefaultPolicy: config.ACLDefaultSameGroup,
			ACLs: []config.ACLRule{{Action: "deny", Src: []string{"*"}, Dst: []string{"*:control"}}}}
		f.b.runtime.policyMu.Unlock()
		ordinary, _ := f.dial(false)
		exchangePathFixture(t, ordinary)
		f.publish(f.quic, time.Second)
		probe := f.action("probe", f.status().Baselines[0].Ref)
		_ = f.send()
		failed := f.finished(probe, "failed")
		if failed.Reason != "denied" || f.status().PreferredRef != "" {
			t.Fatalf("receiver control failure %+v", failed)
		}
		exchangePathFixture(t, ordinary)
	})
	t.Run("CRL immediately retires candidate", func(t *testing.T) {
		f := newPathFixture(t, config.PathOff, true)
		old, _ := f.dial(false)
		f.publish(f.quic, time.Second)
		task := f.action("optimize", f.status().Baselines[0].Ref)
		_ = f.send()
		f.finished(task, "preferred")
		flow, selected := f.dial(false)
		if !isManagedPath(selected) {
			t.Fatal("preference did not hit before revocation")
		}
		ca, err := pki.LoadCertificateFile(f.caCert)
		if err != nil {
			t.Fatal(err)
		}
		key, err := pki.LoadPrivateKeyFile(f.caKey)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		der, err := pki.CreateCRLDER(ca[0], key.(ed25519.PrivateKey),
			[]pki.RevokedSerial{{Serial: f.b.runtime.currentIdentity().Serial, RevokedAt: now}},
			big.NewInt(1), now, now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if updated, err := f.a.runtime.applyCRL(f.ctx, der, []*x509.Certificate{ca[0]}, "fixture"); err != nil || !updated {
			t.Fatalf("revocation %v, updated=%v", err, updated)
		}
		waitUntil(t, 3*time.Second, "CRL closed both local sessions", func() bool {
			s := f.status()
			return selected.IsClosed() && s.PreferredRef == "" &&
				len(f.a.libp2pHost.Network().ConnsToPeer(f.baseline.ID)) == 0
		})
		_ = flow.Close()
		_ = old.Close()
		f.noSend()
	})
}

func TestIsolatedPathWrongCertificateBlocksPortChurn(t *testing.T) {
	f := newPathFixture(t, config.PathOff, true)
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "wrong.crt"), filepath.Join(dir, "wrong.key")
	if _, err := pki.IssueNodeCert(key, cert, "wrong-endpoint", []string{"fixture"}, f.caCert, f.caKey, 1, nil); err != nil {
		t.Fatal(err)
	}
	wrong := buildNodeHandle(t, &config.Config{P2P: config.P2PConfig{
		CAFiles: []string{f.caCert}, NodeCertFile: cert, NodeKeyFile: key,
		ListenAddrs:      []string{"/ip4/127.0.0.3/udp/0/quic-v1"},
		PathOptimization: config.PathOptimization{Accept: true},
	}}, dir)
	t.Cleanup(wrong.close)
	wrong.mustStart(t, f.ctx)
	misdirected := findFixtureAddr(t, wrong.libp2pHost.Addrs(), "quic-v1")
	f.publish(misdirected, time.Second)
	probe := f.action("probe", f.status().Baselines[0].Ref)
	if sent := f.send(); !sent.Equal(misdirected) {
		t.Fatalf("sent to %s, want approved misdirected endpoint %s", sent, misdirected)
	}
	failed := f.finished(probe, "failed")
	if failed.Reason != "identity_failed" || failed.CandidateRef != "" || f.status().PreferredRef != "" {
		t.Fatalf("mismatched certificate entered validation: %+v", failed)
	}
	f.advance(time.Minute + time.Second)
	f.publish(f.quic, 2*time.Second)
	s := f.status()
	if s.Baselines[0].Reason != "identity_failed" || s.Baselines[0].CanProbe {
		t.Fatalf("port-only update unlocked identity rejection: %+v", s)
	}
	f.noSend()
}

func TestIsolatedPathOpenFailureFallsBackBeforeRequestOnly(t *testing.T) {
	f := newPathFixture(t, config.PathOff, true)
	old, ordinary := f.dial(false)
	f.publish(f.quic, time.Second)
	task := f.action("optimize", f.status().Baselines[0].Ref)
	_ = f.send()
	f.finished(task, "preferred")
	preferred, selected := f.dial(false)
	if !isManagedPath(selected) {
		t.Fatal("missing preferred connection")
	}
	if err := selected.Close(); err != nil {
		t.Fatal(err)
	}
	fallback, conn := f.dial(false)
	if conn != ordinary {
		t.Fatal("open before a request failed to fall back to normal")
	}
	exchangePathFixture(t, old)
	exchangePathFixture(t, fallback)
	_ = preferred.Close()

	// A request that reached the receiver then lost its response must be
	// reported to the caller exactly once, even with another viable transport.
	var seen atomic.Int64
	f.b.runtime.streamHost.SetStreamHandler(tunnel.ProtocolID, func(s network.Stream) {
		defer s.ResetWithError(network.StreamResourceLimitExceeded)
		var r map[string]string
		if json.NewDecoder(s).Decode(&r) == nil {
			seen.Add(1)
		}
	})
	_, err := tunnel.Dial(f.ctx, f.a.runtime.streamHost, f.baseline, "path-b", "echo")
	if err == nil || seen.Load() != 1 {
		t.Fatalf("post-write failure: error=%v, requests=%d", err, seen.Load())
	}
}

func TestIsolatedPathHealthAndManualPreferenceAcrossModeChange(t *testing.T) {
	f := newPathFixture(t, config.PathAuto, true)
	old, ordinary := f.dial(false)
	f.publish(f.quic, time.Second)
	job := f.action("optimize", f.status().Baselines[0].Ref)
	_ = f.send()
	f.finished(job, "preferred")
	if err := f.a.runtime.paths.configure(config.PathOptimization{Enabled: true, Mode: config.PathOff}); err != nil {
		t.Fatal(err)
	}
	active, selected := f.dial(false)
	if !isManagedPath(selected) {
		t.Fatal("turning off automation withdrew an independent manual preference")
	}

	// Keep existing business streams alive but prevent new bound Ping replies.
	f.b.runtime.paths.mu.Lock()
	managed := f.b.runtime.paths.inbound[f.a.libp2pHost.ID()]
	if managed == nil {
		f.b.runtime.paths.mu.Unlock()
		t.Fatal("receiver state missing")
	}
	managed.measuring = true
	f.b.runtime.paths.mu.Unlock()

	f.advance(pathHealthInterval + time.Second)
	waitUntil(t, 3*time.Second, "first bound ping failure", func() bool {
		m := f.a.runtime.paths
		m.mu.Lock()
		defer m.mu.Unlock()
		p := m.peers[f.baseline.ID]
		return p.preferred != nil && p.preferred.failures == 1
	})
	f.advance(pathHealthInterval)
	waitUntil(t, 3*time.Second, "second bound ping failure drains preference", func() bool {
		s := f.status()
		return s.LastFallback == "health_failed" && s.PreferredRef == "" && s.Draining == 1
	})
	next, wire := f.dial(false)
	if wire != ordinary {
		t.Fatal("health failure did not fall back")
	}
	exchangePathFixture(t, old)
	exchangePathFixture(t, active)
	exchangePathFixture(t, next)
	_ = active.Close()
	waitUntil(t, 3*time.Second, "failed preference drained", func() bool {
		return len(f.a.runtime.paths.network.PathConns()) == 0
	})
	f.noSend()
}
