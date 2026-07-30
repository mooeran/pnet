package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"pnet/config"
	"pnet/pki"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/urfave/cli/v2"
)

const defaultPeersWait = 2 * time.Second

type connSnapshot struct {
	RemoteAddr string `json:"remote_addr"`
	LocalAddr  string `json:"local_addr"`
	Direction  string `json:"direction"`
	Transport  string `json:"transport"`
	Security   string `json:"security"`
	Muxer      string `json:"muxer"`
}

type peerConnSnapshot struct {
	PeerID   string         `json:"peerid"`
	PeerName string         `json:"peername,omitempty"`
	Groups   []string       `json:"groups,omitempty"`
	Conns    []connSnapshot `json:"conns"`
}

type registrySnapshot struct {
	PeerName  string    `json:"peername"`
	PeerID    string    `json:"peerid"`
	Groups    []string  `json:"groups,omitempty"`
	Addrs     []string  `json:"addrs,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

type peerStatusSnapshot struct {
	LocalPeerName string             `json:"local_peername"`
	LocalPeerID   string             `json:"local_peerid"`
	LocalGroups   []string           `json:"local_groups,omitempty"`
	Connected     []peerConnSnapshot `json:"connected"`
	Registry      []registrySnapshot `json:"registry"`
	CollectedAt   time.Time          `json:"collected_at"`
}

func (r *centerRegistry) listRecords() []registryRecord {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := time.Now()
	out := make([]registryRecord, 0, len(r.records))
	for _, rec := range r.records {
		if !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt) {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].PeerName < out[j].PeerName
	})
	return out
}

func (r *nodeRuntime) collectPeerStatus() peerStatusSnapshot {
	snapshot := peerStatusSnapshot{
		LocalPeerName: r.identity.PeerName,
		LocalPeerID:   r.host.ID().String(),
		LocalGroups:   append([]string(nil), r.identity.Groups...),
		CollectedAt:   time.Now(),
	}
	if r.host == nil {
		return snapshot
	}

	byPeer := make(map[libp2ppeer.ID]*peerConnSnapshot)
	for _, conn := range r.host.Network().Conns() {
		if conn == nil {
			continue
		}
		peerID := conn.RemotePeer()
		entry, ok := byPeer[peerID]
		if !ok {
			entry = &peerConnSnapshot{PeerID: peerID.String()}
			if identity, ok := r.verifiedPeers.VerifiedIdentity(peerID); ok {
				entry.PeerName = identity.PeerName
				entry.Groups = append([]string(nil), identity.Groups...)
			}
			byPeer[peerID] = entry
		}
		state := conn.ConnState()
		entry.Conns = append(entry.Conns, connSnapshot{
			RemoteAddr: conn.RemoteMultiaddr().String(),
			LocalAddr:  conn.LocalMultiaddr().String(),
			Direction:  conn.Stat().Direction.String(),
			Transport:  state.Transport,
			Security:   string(state.Security),
			Muxer:      string(state.StreamMultiplexer),
		})
	}
	snapshot.Connected = make([]peerConnSnapshot, 0, len(byPeer))
	for _, entry := range byPeer {
		sort.Slice(entry.Conns, func(i, j int) bool {
			return entry.Conns[i].RemoteAddr < entry.Conns[j].RemoteAddr
		})
		snapshot.Connected = append(snapshot.Connected, *entry)
	}
	sort.Slice(snapshot.Connected, func(i, j int) bool {
		left := snapshot.Connected[i].PeerName
		if left == "" {
			left = snapshot.Connected[i].PeerID
		}
		right := snapshot.Connected[j].PeerName
		if right == "" {
			right = snapshot.Connected[j].PeerID
		}
		return left < right
	})

	if r.registry != nil {
		for _, rec := range r.registry.listRecords() {
			snapshot.Registry = append(snapshot.Registry, registrySnapshot{
				PeerName:  rec.PeerName,
				PeerID:    rec.PeerID,
				Groups:    append([]string(nil), rec.Groups...),
				Addrs:     append([]string(nil), rec.Addrs...),
				ExpiresAt: rec.ExpiresAt,
			})
		}
	}
	return snapshot
}

func writePeerStatus(w fmtWriter, snapshot peerStatusSnapshot, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(snapshot)
	}
	if _, err := fmt.Fprintf(w, "local peername=%s peerid=%s", snapshot.LocalPeerName, snapshot.LocalPeerID); err != nil {
		return err
	}
	if len(snapshot.LocalGroups) > 0 {
		if _, err := fmt.Fprintf(w, " groups=%s", strings.Join(snapshot.LocalGroups, ",")); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "\nconnected=%d\n", len(snapshot.Connected)); err != nil {
		return err
	}
	for _, peer := range snapshot.Connected {
		label := peer.PeerName
		if label == "" {
			label = peer.PeerID
		}
		if _, err := fmt.Fprintf(w, "  %s peerid=%s", label, peer.PeerID); err != nil {
			return err
		}
		if len(peer.Groups) > 0 {
			if _, err := fmt.Fprintf(w, " groups=%s", strings.Join(peer.Groups, ",")); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		for _, conn := range peer.Conns {
			if _, err := fmt.Fprintf(w, "    %s %s transport=%s security=%s muxer=%s\n",
				conn.Direction, conn.RemoteAddr, conn.Transport, conn.Security, conn.Muxer); err != nil {
				return err
			}
		}
	}
	if _, err := fmt.Fprintf(w, "registry=%d\n", len(snapshot.Registry)); err != nil {
		return err
	}
	for _, rec := range snapshot.Registry {
		if _, err := fmt.Fprintf(w, "  %s peerid=%s", rec.PeerName, rec.PeerID); err != nil {
			return err
		}
		if len(rec.Groups) > 0 {
			if _, err := fmt.Fprintf(w, " groups=%s", strings.Join(rec.Groups, ",")); err != nil {
				return err
			}
		}
		if len(rec.Addrs) > 0 {
			if _, err := fmt.Fprintf(w, " addrs=%s", strings.Join(rec.Addrs, ",")); err != nil {
				return err
			}
		}
		if !rec.ExpiresAt.IsZero() {
			if _, err := fmt.Fprintf(w, " expires=%s", rec.ExpiresAt.Format(time.RFC3339)); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	return nil
}

type fmtWriter interface {
	Write([]byte) (int, error)
}

func RunPeers(ctx *cli.Context) error {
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
	wait := ctx.Duration("wait")
	if wait <= 0 {
		wait = defaultPeersWait
	}
	timeout := ctx.Duration("timeout")
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	peersCtx, cancel := context.WithTimeout(ctx.Context, timeout)
	defer cancel()

	if err := runtime.ensureMemberSyncManager(peersCtx); err != nil {
		return err
	}
	if len(cfg.P2P.BootAddrs) > 0 {
		if err := runtime.connectBootAddrs(peersCtx, true); err != nil {
			if !strings.Contains(err.Error(), errNoBootAddrConnected.Error()) {
				return err
			}
		}
	}
	select {
	case <-time.After(wait):
	case <-peersCtx.Done():
		return peersCtx.Err()
	}

	snapshot := runtime.collectPeerStatus()
	return writePeerStatus(ctx.App.Writer, snapshot, ctx.Bool("json"))
}

func dumpPeerStatusToStderr(runtime *nodeRuntime) {
	if runtime == nil {
		return
	}
	snapshot := runtime.collectPeerStatus()
	if err := writePeerStatus(os.Stderr, snapshot, false); err != nil {
		fmt.Fprintf(os.Stderr, "pnet peers status: %v\n", err)
	}
}
