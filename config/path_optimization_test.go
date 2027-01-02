package config

import (
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

func TestPathOptimizationLocalDefaultsAndValidation(t *testing.T) {
	var cfg P2PConfig
	if !cfg.ConnectionDiagnosticsEnabled() || cfg.PathOptimization.Enabled || cfg.PathOptimization.Accept ||
		cfg.PathOptimization.EffectiveMode() != PathOff {
		t.Fatalf("invalid defaults: %+v", cfg)
	}
	disabled := false
	cfg.ConnectionDiagnostics = &disabled
	if cfg.ConnectionDiagnosticsEnabled() {
		t.Fatal("diagnostic collection flag ignored")
	}
	_, pub, err := crypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		config PathOptimization
		valid  bool
	}{
		{PathOptimization{Enabled: true, Mode: PathObserve}, true},
		{PathOptimization{Accept: true, Mode: PathAuto}, true},
		{PathOptimization{Mode: "automatic"}, false},
		{PathOptimization{Peers: map[string]PathPeerPolicy{"not-a-peer-id": {AllowPrivate: true}}}, false},
		{PathOptimization{Peers: map[string]PathPeerPolicy{id.String(): {
			AllowAddrs: []string{"/ip4/192.0.2.8/udp/8000/quic-v1"},
		}}}, true},
		{PathOptimization{Peers: map[string]PathPeerPolicy{id.String(): {
			AllowAddrs: []string{"/dns4/example.invalid/udp/8000/quic-v1"},
		}}}, false},
	} {
		if err := tc.config.Validate(); (err == nil) != tc.valid {
			t.Errorf("%+v valid=%v, got %v", tc.config, tc.valid, err)
		}
	}
	for _, extra := range []string{"connection_diagnostics: false", "path_optimization: {enabled: true}",
		"path_optimization: {enabled: false}", "path_optimization: {}"} {
		data := []byte("p2p:\n  " + extra + "\n")
		if err := ValidateSupplement(data); err == nil || !strings.Contains(err.Error(), "local settings") {
			t.Errorf("accepted remotely supplied %s: %v", extra, err)
		}
	}
}

func TestPathEndpointRequiresExactQUICAndUnmapsIPv4(t *testing.T) {
	mapped := ma.StringCast("/ip6/::ffff:192.0.2.8/udp/8000/quic-v1")
	socket, addr, err := PathEndpoint(mapped)
	if err != nil || socket.String() != "192.0.2.8:8000" || addr.String() != "/ip4/192.0.2.8/udp/8000/quic-v1" {
		t.Fatalf("mapped endpoint %s %s %v", socket, addr, err)
	}
	for _, raw := range []string{
		"/ip4/192.0.2.8/udp/0/quic-v1",
		"/ip4/192.0.2.8/tcp/8000/ws",
		"/dns4/example.invalid/udp/8000/quic-v1",
		"/ip4/192.0.2.8/udp/8000/quic-v1/webtransport",
		"/ip4/192.0.2.8/udp/8000/quic-v1/p2p-circuit",
	} {
		if _, _, err := PathEndpoint(ma.StringCast(raw)); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}
