package service

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"pnet/build"
	"pnet/config"
	"pnet/configmerge"
	"pnet/enroll"
	"pnet/pki"
	"pnet/webui"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

const presenceSampleInterval = 15 * time.Second

type webuiBackend struct {
	baseCtx     context.Context
	runtime     *nodeRuntime
	enrollSrv   *enroll.Server
	store       *webui.ConfigStore
	metaStore   *webui.NodeMetaStore
	publishHook func(ctx context.Context, peerName string) error
	aclHook     func(ctx context.Context) error
	startedAt   time.Time
	presenceMu  sync.Mutex
	presence    map[string]presenceSpan
}

type presenceSpan struct {
	status            string
	since             time.Time
	presenceDeadline  time.Time
}

func resolveWebUIMetaPath(cfg *config.Config, configPath string) string {
	if cfg != nil {
		if path := strings.TrimSpace(cfg.WebUI.StateFile); path != "" {
			return path
		}
		if esPath := strings.TrimSpace(cfg.EnrollServer.StateFile); esPath != "" {
			return filepath.Join(filepath.Dir(esPath), "webui-meta.json")
		}
		if cfgDir := strings.TrimSpace(cfg.P2P.ConfigDir); cfgDir != "" {
			return filepath.Join(cfgDir, "_webui_meta.json")
		}
	}
	if cp := strings.TrimSpace(configPath); cp != "" {
		return filepath.Join(filepath.Dir(cp), "webui-meta.json")
	}
	return ""
}

func newWebUIBackend(baseCtx context.Context, r *nodeRuntime, enrollSrv *enroll.Server, configPath string) (*webuiBackend, error) {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	metaStore, err := webui.NewNodeMetaStore(resolveWebUIMetaPath(r.cfg, configPath))
	if err != nil {
		return nil, err
	}
	hasAdmin := r.currentIdentity().HasRole("config-admin")
	b := &webuiBackend{
		baseCtx:   baseCtx,
		runtime:   r,
		enrollSrv: enrollSrv,
		metaStore: metaStore,
		startedAt: time.Now(),
	}
	b.store = &webui.ConfigStore{
		ConfigDir:         r.cfg.P2P.ConfigDir,
		ControlConfigPath: configPath,
		HasConfigAdmin:    hasAdmin,
		NodeYAMLLock: func() func() {
			r.configNodeYAMLMu.Lock()
			return r.configNodeYAMLMu.Unlock
		},
		OnNodeChanged: func(_ context.Context, peerName string) error {
			return b.publishNodeConfig(peerName)
		},
		OnACLChanged: func(_ context.Context) error {
			return b.publishACLConfig()
		},
	}
	return b, nil
}

func (b *webuiBackend) publishNodeConfig(peerName string) error {
	if b.publishHook != nil {
		return b.publishHook(b.baseCtx, peerName)
	}
	if !b.runtime.currentIdentity().HasRole("config-admin") || b.runtime.memberSyncMgr == nil {
		return nil
	}
	return b.runtime.memberSyncMgr.publishTargetConfigIfChanged(b.baseCtx, peerName)
}

func (b *webuiBackend) publishACLConfig() error {
	if b.aclHook != nil {
		return b.aclHook(b.baseCtx)
	}
	localID := b.runtime.currentIdentity()
	if !localID.HasRole("config-admin") {
		return nil
	}
	if b.runtime.memberSyncMgr == nil {
		supplement, err := b.runtime.buildConfigSupplement(localID.PeerName)
		if err != nil {
			return err
		}
		merged := configmerge.Merge(b.runtime.cfg, supplement)
		b.runtime.applyMergedConfig(b.baseCtx, merged, "config-dir:self")
		return nil
	}
	if err := b.runtime.memberSyncMgr.publishTargetConfigIfChanged(b.baseCtx, localID.PeerName); err != nil {
		return err
	}
	return b.runtime.memberSyncMgr.publishAllKnownConfigs(b.baseCtx)
}

func serveWebUIServer(ctx context.Context, r *nodeRuntime, backend *webuiBackend) (*webui.Server, error) {
	srv, err := webui.NewServer(r.cfg.WebUI, backend)
	if err != nil {
		return nil, fmt.Errorf("web_ui: %w", err)
	}
	listenAddr := r.cfg.WebUI.ListenValue()
	ln, err := NetListen(listenAddr)
	if err != nil {
		return nil, fmt.Errorf("web_ui: listen %s: %w", listenAddr, err)
	}
	if err := srv.Serve(ctx, ln); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("web_ui: serve: %w", err)
	}
	go backend.runPresenceSampler(ctx)
	return srv, nil
}

func startWebUIServer(ctx context.Context, r *nodeRuntime, enrollSrv *enroll.Server, configPath string) (*webui.Server, error) {
	backend, err := newWebUIBackend(ctx, r, enrollSrv, configPath)
	if err != nil {
		return nil, fmt.Errorf("web_ui: %w", err)
	}
	r.setRegistryPresenceHook(backend.noteRegistryPresenceHeartbeat)
	return serveWebUIServer(ctx, r, backend)
}

func (b *webuiBackend) runPresenceSampler(ctx context.Context) {
	if b == nil {
		return
	}
	ticker := time.NewTicker(presenceSampleInterval)
	defer ticker.Stop()
	b.samplePresence(time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			b.samplePresence(now)
		}
	}
}

func (b *webuiBackend) samplePresence(now time.Time) {
	items, seenByName := b.enumerateNodeItems(now)
	b.presenceMu.Lock()
	defer b.presenceMu.Unlock()
	active := make(map[string]struct{}, len(items))
	for _, item := range items {
		name := item.PeerName
		if name == "" {
			continue
		}
		directOnline := len(item.Conns) > 0
		if item.Status != "online" && item.Status != "offline" {
			delete(b.presence, name)
			continue
		}
		active[name] = struct{}{}
		b.trackStatusSinceLocked(name, item.Status, item.IsLocal, seenByName[name], now, directOnline)
	}
	for name := range b.presence {
		if _, ok := active[name]; !ok {
			delete(b.presence, name)
		}
	}
}

func (b *webuiBackend) Overview() webui.OverviewResponse {
	r := b.runtime
	localID := r.currentIdentity()
	var peerID string
	if r.host != nil {
		peerID = r.host.ID().String()
	} else {
		peerID = localID.PeerID
	}
	var crlNum int64
	if b.enrollSrv != nil {
		_, crlNum = b.enrollSrv.Revocations()
	}
	es := r.cfg.EnrollServer
	esSettings := webui.EnrollServerSettings{Enabled: es.Enabled}
	if es.Enabled {
		esSettings.Listen = es.Listen
		esSettings.PublicAddr = es.PublicAddrValue()
		esSettings.PublicTLS = es.PublicTLS
		esSettings.CACertFile = es.CACertFile
		esSettings.CertDays = es.CertDaysValue()
		esSettings.PendingTTL = es.PendingTTLValue().String()
		esSettings.DefaultGroups = append([]string(nil), es.DefaultGroups...)
	}
	relayMax := r.cfg.P2P.RelayService.MaxCircuits
	if relayMax <= 0 {
		relayMax = 512
	}
	return webui.OverviewResponse{
		PeerName: localID.PeerName,
		PeerID:   peerID,
		Groups:   append([]string(nil), localID.Groups...),
		Roles:    append([]string(nil), localID.Roles...),
		Capabilities: webui.Capabilities{
			HasEnroll:      b.enrollSrv != nil,
			HasConfigAdmin: localID.HasRole("config-admin"),
			HasConfigDir:   strings.TrimSpace(r.cfg.P2P.ConfigDir) != "",
		},
		CRLNumber: crlNum,
		Settings: webui.SettingsSummary{
			EnrollServer: esSettings,
			P2P: webui.P2PSettings{
				ListenAddrs:      append([]string(nil), r.cfg.P2P.ListenAddrs...),
				ExternalAddrs:    append([]string(nil), r.cfg.P2P.ExternalAddrs...),
				ObfsEnabled:      r.cfg.P2P.ObfsEnabled(),
				ObfsKeySet:       strings.TrimSpace(r.cfg.P2P.ObfsKey) != "",
				StreamsPerPeer:   r.cfg.P2P.StreamsPerPeerValue(),
				RelayEnabled:     r.cfg.P2P.RelayService.Enabled,
				RelayMaxCircuits: relayMax,
				ConfigDir:        r.cfg.P2P.ConfigDir,
			},
			WebUI: webui.WebUISettings{
				Listen:     r.cfg.WebUI.ListenValue(),
				SessionTTL: r.cfg.WebUI.SessionTTLValue().String(),
				AuthModes:  webui.AuthModes(r.cfg.WebUI),
			},
		},
	}
}

func (b *webuiBackend) enumerateNodeItems(now time.Time) ([]*webui.NodeItem, map[string]time.Time) {
	r := b.runtime
	localIdentity := r.currentIdentity()
	byName := make(map[string]*webui.NodeItem)

	// 1. Local node
	localPeerID := localIdentity.PeerID
	var localAddrs []string
	if r.host != nil {
		localPeerID = r.host.ID().String()
		for _, a := range r.host.Addrs() {
			localAddrs = append(localAddrs, a.String())
		}
	}
	localConnSummary := "local"
	if r.cfg.P2P.RelayService.Enabled {
		localConnSummary = "local · relay:ON"
	}
	localNode := &webui.NodeItem{
		PeerName:    localIdentity.PeerName,
		PeerID:      localPeerID,
		Version:     build.AppVersion(),
		Status:      "online",
		IsLocal:     true,
		Groups:      append([]string(nil), localIdentity.Groups...),
		Roles:       append([]string(nil), localIdentity.Roles...),
		ConnSummary: localConnSummary,
		Transport:   "local",
		RemoteAddrs: localAddrs,
		Serial:      localIdentity.Serial,
	}
	if r.localCerts != nil {
		if leaf := r.localCerts.Leaf(); leaf != nil {
			na := leaf.NotAfter
			localNode.NotAfter = &na
			localNode.Serial = leaf.SerialNumber.String()
		}
	} else if !localIdentity.NotAfter.IsZero() {
		na := localIdentity.NotAfter
		localNode.NotAfter = &na
	}
	if localNode.PeerName != "" {
		byName[localNode.PeerName] = localNode
	}

	// 2. Live connected peers and registry snapshot
	var snap peerStatusSnapshot
	seenByName := map[string]time.Time{}
	if r.host != nil {
		snap = r.collectPeerStatus()
	} else if r.registry != nil {
		for _, rec := range r.registry.listRecords() {
			snap.Registry = append(snap.Registry, registrySnapshotFrom(rec))
		}
	}
	for _, p := range snap.Connected {
		name := p.PeerName
		if name == "" {
			name = p.PeerID
		}
		if name == localIdentity.PeerName {
			continue
		}
		conns := make([]webui.NodeConn, 0, len(p.Conns))
		addrs := make([]string, 0, len(p.Conns))
		for _, c := range p.Conns {
			conns = append(conns, webui.NodeConn{
				RemoteAddr: c.RemoteAddr,
				LocalAddr:  c.LocalAddr,
				Direction:  c.Direction,
				Transport:  c.Transport,
				Security:   c.Security,
				Muxer:      c.Muxer,
			})
			addrs = append(addrs, c.RemoteAddr)
		}
		transport, summary := summarizeNodeConns(p.Conns)
		item := &webui.NodeItem{
			PeerName:    name,
			PeerID:      p.PeerID,
			Version:     p.Version,
			Status:      "online",
			Groups:      append([]string(nil), p.Groups...),
			ConnSummary: summary,
			Transport:   transport,
			RemoteAddrs: addrs,
			Conns:       conns,
		}
		if r.verifiedPeers != nil {
			if pid, err := libp2ppeer.Decode(p.PeerID); err == nil {
				if id, ok := r.verifiedPeers.VerifiedIdentity(pid); ok {
					if !id.NotAfter.IsZero() {
						na := id.NotAfter
						item.NotAfter = &na
					}
					if id.Serial != "" {
						item.Serial = id.Serial
					}
				}
			}
		}
		if item.Serial != "" && r.revocations != nil && r.revocations.IsSerialRevoked(item.Serial) {
			item.Status = "offline"
			item.ConnSummary = "离线"
			item.Transport = ""
		}
		byName[name] = item
	}

	for _, rec := range snap.Registry {
		if rec.PeerName == "" || rec.PeerName == localIdentity.PeerName {
			continue
		}
		exp := rec.ExpiresAt
		if !rec.SeenAt.IsZero() {
			seenByName[rec.PeerName] = rec.SeenAt
		}
		regRevoked := r.memberSyncMgr != nil && r.memberSyncMgr.registryPeerCertRevoked(rec.PeerName)
		if regRevoked && !registryRevocationOverridesLivePresence(byName[rec.PeerName], r.revocations) {
			b.clearPresenceSpan(rec.PeerName)
		}
		item, ok := byName[rec.PeerName]
		if !ok {
			status := "offline"
			summary := "离线"
			if regRevoked {
				status = "revoked"
				summary = "已吊销"
			} else if presenceFresh(rec.SeenAt, now) {
				status = "online"
				summary = "已注册 (mesh)"
			}
			item = &webui.NodeItem{
				PeerName:    rec.PeerName,
				PeerID:      rec.PeerID,
				Status:      status,
				Groups:      append([]string(nil), rec.Groups...),
				ConnSummary: summary,
				RemoteAddrs: append([]string(nil), rec.Addrs...),
				RegExpires:  &exp,
			}
			byName[rec.PeerName] = item
			continue
		}
		if item.PeerID == "" {
			item.PeerID = rec.PeerID
		}
		if len(item.Groups) == 0 && len(rec.Groups) > 0 {
			item.Groups = append([]string(nil), rec.Groups...)
		}
		if len(item.RemoteAddrs) == 0 && len(rec.Addrs) > 0 {
			item.RemoteAddrs = append([]string(nil), rec.Addrs...)
		}
		item.RegExpires = &exp
		if regRevoked && len(item.Conns) == 0 {
			item.Status = "revoked"
			item.ConnSummary = "已吊销"
			item.Transport = ""
		}
	}

	// 3. Enrolled node records
	if b.enrollSrv != nil {
		for _, rec := range b.enrollSrv.Nodes() {
			if rec.PeerName == "" {
				continue
			}
			item, ok := byName[rec.PeerName]
			if !ok {
				item = &webui.NodeItem{
					PeerName: rec.PeerName,
					PeerID:   rec.PeerID,
					Groups:   append([]string(nil), rec.Groups...),
				}
				byName[rec.PeerName] = item
			}
			item.Enrolled = true
			if rec.Hostname != "" {
				item.Hostname = rec.Hostname
			}
			if rec.OS != "" {
				item.OS = rec.OS
			}
			pendingRenew := rec.Status == enroll.NodeActive && len(rec.Certs) == 0 && len(rec.SupersededCerts) > 0
			if pendingRenew {
				item.PendingRenew = true
				item.Groups = append([]string(nil), rec.Groups...)
			} else if len(item.Groups) == 0 && len(rec.Groups) > 0 {
				item.Groups = append([]string(nil), rec.Groups...)
			}
			if item.PeerID == "" {
				item.PeerID = rec.PeerID
			}
			if na := rec.NotAfter(); !na.IsZero() {
				item.NotAfter = &na
			}
			if latest := latestCertSerial(rec.Certs); latest != "" {
				item.Serial = latest
			}
			item.RevokedAt = rec.RevokedAt
			if rec.Status == enroll.NodeRevoked {
				b.clearPresenceSpan(rec.PeerName)
				item.Status = "revoked"
				item.ConnSummary = "已吊销"
				item.Transport = ""
			} else if pendingRenew && len(item.Conns) == 0 && item.Status != "revoked" {
				item.Status = "offline"
				item.ConnSummary = "待重签证书"
				item.Transport = ""
			} else if item.Status == "" {
				item.Status = "offline"
				item.ConnSummary = "离线"
			}
		}
	}

	out := make([]*webui.NodeItem, 0, len(byName))
	for _, item := range byName {
		out = append(out, item)
	}
	return out, seenByName
}

func (b *webuiBackend) Nodes() []webui.NodeItem {
	return b.nodesAt(time.Now())
}

func (b *webuiBackend) nodesAt(now time.Time) []webui.NodeItem {
	r := b.runtime
	raw, seenByName := b.enumerateNodeItems(now)
	out := make([]webui.NodeItem, 0, len(raw))
	for _, item := range raw {
		if item.Groups == nil {
			item.Groups = []string{}
		}
		if b.metaStore != nil {
			item.DisplayName = b.metaStore.GetDisplayName(item.PeerName)
		}
		if item.Version == "" && r.host != nil && item.PeerID != "" {
			if pid, err := libp2ppeer.Decode(item.PeerID); err == nil {
				item.Version = peerAppVersion(r.host, pid)
			}
		}
		item.HasConfig = b.store.HasNodeConfig(item.PeerName)
		directOnline := len(item.Conns) > 0
		if since, ok := b.trackStatusSince(item.PeerName, item.Status, item.IsLocal, seenByName[item.PeerName], now, directOnline); ok {
			item.StatusSince = &since
		}
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := nodeSortRank(out[i]), nodeSortRank(out[j])
		if ri != rj {
			return ri < rj
		}
		return out[i].PeerName < out[j].PeerName
	})
	return out
}

// registryRevocationOverridesLivePresence reports whether a live, unrevoked
// connection should keep its online span despite a revoked cached announcement.
func registryRevocationOverridesLivePresence(item *webui.NodeItem, revocations *pki.CRLSet) bool {
	if item == nil || len(item.Conns) == 0 {
		return false
	}
	if item.Serial == "" || revocations == nil {
		return true
	}
	return !revocations.IsSerialRevoked(item.Serial)
}

// presenceDeadlineFromAnnouncement is the latest presence window end implied by
// registry SeenAt and the signed announcement timestamp.
func presenceDeadlineFromAnnouncement(sinceSeen, signedAt time.Time) time.Time {
	deadline := signedAt.Add(presenceOnlineTTL)
	if !sinceSeen.IsZero() {
		if seenDeadline := sinceSeen.Add(presenceOnlineTTL); seenDeadline.After(deadline) {
			deadline = seenDeadline
		}
	}
	return deadline
}

// noteRegistryPresenceHeartbeat records a mesh heartbeat at ingestion time so
// later UI samples do not treat an unseen intermediate heartbeat as a lapse.
// sinceSeen matches registry SeenAt; signedAt is the raw announcement time and
// drives freshness and deadline extension on existing spans.
func (b *webuiBackend) noteRegistryPresenceHeartbeat(peerName string, sinceSeen, signedAt time.Time) {
	if b == nil || peerName == "" || (sinceSeen.IsZero() && signedAt.IsZero()) {
		return
	}
	if signedAt.IsZero() {
		signedAt = sinceSeen
	}
	ingest := time.Now()
	b.presenceMu.Lock()
	defer b.presenceMu.Unlock()
	if b.presence == nil {
		b.presence = make(map[string]presenceSpan)
	}
	cur, ok := b.presence[peerName]
	if !ok || cur.status != "online" {
		if !presenceFresh(signedAt, ingest) {
			return
		}
		since := sinceSeen
		if since.IsZero() {
			since = signedAt
		}
		b.presence[peerName] = presenceSpan{
			status:           "online",
			since:            since,
			presenceDeadline: presenceDeadlineFromAnnouncement(sinceSeen, signedAt),
		}
		return
	}
	if signedAt.After(cur.presenceDeadline) {
		return
	}
	deadline := presenceDeadlineFromAnnouncement(sinceSeen, signedAt)
	if deadline.After(cur.presenceDeadline) {
		cur.presenceDeadline = deadline
		b.presence[peerName] = cur
	}
}

func (b *webuiBackend) clearPresenceSpan(name string) {
	if b == nil || name == "" {
		return
	}
	b.presenceMu.Lock()
	delete(b.presence, name)
	b.presenceMu.Unlock()
}

func (b *webuiBackend) trackStatusSince(name, status string, isLocal bool, seen, now time.Time, directOnline bool) (time.Time, bool) {
	if b == nil || name == "" || (status != "online" && status != "offline") {
		return time.Time{}, false
	}
	b.presenceMu.Lock()
	defer b.presenceMu.Unlock()
	return b.trackStatusSinceLocked(name, status, isLocal, seen, now, directOnline)
}

// trackStatusSinceLocked records when a peer entered its current online or
// offline status. directOnline keeps mesh peers with live connections online
// even when their signed announcement is stale.
func (b *webuiBackend) trackStatusSinceLocked(name, status string, isLocal bool, seen, now time.Time, directOnline bool) (time.Time, bool) {
	if name == "" || (status != "online" && status != "offline") {
		return time.Time{}, false
	}
	if b.presence == nil {
		b.presence = make(map[string]presenceSpan)
	}
	cur, tracked := b.presence[name]
	deadline := time.Time{}
	if !seen.IsZero() {
		deadline = seen.Add(presenceOnlineTTL)
	}
	if tracked && cur.status == "online" && status == "online" {
		if !isLocal && !directOnline && !seen.IsZero() {
			if now.After(deadline) {
				since := deadline
				if !cur.since.IsZero() && since.Before(cur.since) {
					since = cur.since
				}
				b.presence[name] = presenceSpan{status: "offline", since: since, presenceDeadline: deadline}
				return since, true
			}
			if !cur.presenceDeadline.IsZero() && now.After(cur.presenceDeadline) && presenceFresh(seen, now) && !seen.Before(cur.presenceDeadline) {
				if !presenceFresh(cur.since, now) {
					since := now
					b.presence[name] = presenceSpan{status: "online", since: since, presenceDeadline: deadline}
					return since, true
				}
				if !deadline.IsZero() && deadline.After(cur.presenceDeadline) {
					cur.presenceDeadline = deadline
					b.presence[name] = cur
				}
				return cur.since, true
			}
		}
		if tracked && cur.status == status {
			if !deadline.IsZero() && deadline.After(cur.presenceDeadline) {
				cur.presenceDeadline = deadline
				b.presence[name] = cur
			}
			return cur.since, true
		}
	}
	if tracked && cur.status == status {
		return cur.since, true
	}
	since := now
	if !tracked {
		switch {
		case status == "online" && isLocal && !b.startedAt.IsZero() && !b.startedAt.After(now):
			since = b.startedAt
		case status == "offline":
			hint := seen.Add(presenceOnlineTTL)
			if seen.IsZero() || hint.After(now) {
				return time.Time{}, false
			}
			since = hint
		}
	} else if cur.status == "online" && status == "offline" {
		since = now
		if !seen.IsZero() {
			hint := seen.Add(presenceOnlineTTL)
			if hint.Before(since) {
				since = hint
			}
		}
		if !cur.since.IsZero() && since.Before(cur.since) {
			since = cur.since
		}
	}
	span := presenceSpan{status: status, since: since}
	if status == "online" && !deadline.IsZero() {
		span.presenceDeadline = deadline
	}
	b.presence[name] = span
	return since, true
}

func nodeSortRank(n webui.NodeItem) int {
	if n.IsLocal {
		return 0
	}
	switch n.Status {
	case "online":
		return 1
	case "offline":
		return 2
	default:
		return 3
	}
}

func latestCertSerial(certs []enroll.IssuedCert) string {
	var latestTime time.Time
	var serial string
	for _, c := range certs {
		if serial == "" || c.NotAfter.After(latestTime) {
			latestTime = c.NotAfter
			serial = c.Serial
		}
	}
	return serial
}

func summarizeNodeConns(conns []connSnapshot) (transport, summary string) {
	if len(conns) == 0 {
		return "", "-"
	}
	for _, c := range conns {
		if strings.Contains(c.RemoteAddr, "/p2p-circuit") {
			continue
		}
		proto := "TCP"
		if strings.Contains(c.RemoteAddr, "/quic") || strings.Contains(strings.ToLower(c.Transport), "quic") {
			proto = "QUIC"
		} else if strings.Contains(c.RemoteAddr, "/ws") || strings.Contains(c.RemoteAddr, "/wss") {
			proto = "WS"
		}
		if host := extractMultiaddrHost(c.RemoteAddr); host != "" {
			return "direct", fmt.Sprintf("%s 直连 · %s", proto, host)
		}
		return "direct", proto + " 直连"
	}
	return "relay", "经中继 (circuit)"
}

func extractMultiaddrHost(raw string) string {
	maddr, err := ma.NewMultiaddr(raw)
	if err != nil {
		return ""
	}
	for _, code := range []int{ma.P_IP4, ma.P_IP6, ma.P_DNS4, ma.P_DNS6, ma.P_DNS} {
		if v, err := maddr.ValueForProtocol(code); err == nil && v != "" {
			return v
		}
	}
	return ""
}

func (b *webuiBackend) PingNode(ctx context.Context, peerName string) (time.Duration, error) {
	if b.runtime.host == nil {
		return 0, fmt.Errorf("p2p host is not running")
	}
	return b.runtime.pingPeer(ctx, peerName)
}

func (b *webuiBackend) UpdateNodeGroups(peerName string, groups []string) (*enroll.NodeRecord, error) {
	if b.enrollSrv == nil {
		return nil, webui.ErrDisabled
	}
	return b.enrollSrv.UpdateGroups(peerName, groups)
}

func (b *webuiBackend) RenameNodePeer(old, new string) (*enroll.NodeRecord, error) {
	if b.enrollSrv == nil {
		return nil, webui.ErrDisabled
	}
	return b.enrollSrv.RenamePeer(old, new)
}

func (b *webuiBackend) SetNodeDisplayName(peerName, displayName string) (string, error) {
	if b.metaStore == nil {
		return "", webui.ErrDisabled
	}
	cleanPeer, err := webui.ValidatePeerPathName(peerName)
	if err != nil {
		return "", err
	}
	cleanName, err := webui.NormalizeDisplayName(displayName)
	if err != nil {
		return "", err
	}
	if cleanName != "" && !b.hasKnownNode(cleanPeer) {
		return "", fmt.Errorf("%w: node %q", webui.ErrNotFound, cleanPeer)
	}
	return b.metaStore.SetDisplayName(cleanPeer, cleanName)
}

func (b *webuiBackend) hasKnownNode(peerName string) bool {
	for _, n := range b.Nodes() {
		if n.PeerName == peerName {
			return true
		}
	}
	return b.store != nil && b.store.HasNodeConfig(peerName)
}

func (b *webuiBackend) EnrollState() webui.EnrollStateResponse {
	if b.enrollSrv == nil {
		return webui.EnrollStateResponse{Enabled: false}
	}
	revoked, crlNum := b.enrollSrv.Revocations()
	return webui.EnrollStateResponse{
		Enabled:       true,
		Pending:       b.enrollSrv.Pending(),
		AuthKeys:      b.enrollSrv.AuthKeys(),
		Revoked:       revoked,
		CRLNumber:     crlNum,
		JoinToken:     b.enrollSrv.JoinToken(""),
		PublicAddr:    b.runtime.cfg.EnrollServer.PublicAddrValue(),
		PublicTLS:     b.runtime.cfg.EnrollServer.PublicTLS,
		DefaultGroups: append([]string(nil), b.runtime.cfg.EnrollServer.DefaultGroups...),
	}
}

func (b *webuiBackend) ApproveEnroll(ref string, groups []string, force bool) (*enroll.NodeRecord, error) {
	if b.enrollSrv == nil {
		return nil, webui.ErrDisabled
	}
	rec, err := b.enrollSrv.Approve(ref, groups, force)
	if err != nil {
		return nil, err
	}
	if b.runtime.currentIdentity().HasRole("config-admin") && b.store.HasNodeConfig(rec.PeerName) {
		_ = b.publishNodeConfig(rec.PeerName)
	}
	return rec, nil
}

func (b *webuiBackend) RejectEnroll(ref, reason string) error {
	if b.enrollSrv == nil {
		return webui.ErrDisabled
	}
	return b.enrollSrv.Reject(ref, reason)
}

func (b *webuiBackend) RevokeNode(peerName string) (*enroll.NodeRecord, error) {
	if b.enrollSrv == nil {
		return nil, webui.ErrDisabled
	}
	return b.enrollSrv.Revoke(peerName)
}

func (b *webuiBackend) CreateAuthKey(groups []string, reusable bool, ttl time.Duration, description string) (webui.AuthKeyCreateResponse, error) {
	if b.enrollSrv == nil {
		return webui.AuthKeyCreateResponse{}, webui.ErrDisabled
	}
	plain, info, err := b.enrollSrv.CreateAuthKey(groups, reusable, ttl, description)
	if err != nil {
		return webui.AuthKeyCreateResponse{}, err
	}
	return webui.AuthKeyCreateResponse{
		Key:   plain,
		Token: b.enrollSrv.JoinToken(plain),
		Info:  info,
	}, nil
}

func (b *webuiBackend) DeleteAuthKey(id string) error {
	if b.enrollSrv == nil {
		return webui.ErrDisabled
	}
	return b.enrollSrv.DeleteAuthKey(id)
}

func (b *webuiBackend) ListConfigs() (webui.ConfigListResponse, error) {
	return b.store.List()
}

func (b *webuiBackend) ReadConfig(scope, name string) (webui.ConfigFileResponse, error) {
	return b.store.Read(scope, name)
}

func (b *webuiBackend) WriteConfig(ctx context.Context, scope, name, content string) (webui.ConfigWriteResponse, error) {
	return b.store.Write(ctx, scope, name, content)
}

func (b *webuiBackend) DeleteConfig(ctx context.Context, scope, name string) error {
	return b.store.Delete(ctx, scope, name)
}

func (b *webuiBackend) ApplyGroupConfig(ctx context.Context, groupName string, dryRun bool) (webui.ApplyGroupResponse, error) {
	var targets []string
	for _, n := range b.Nodes() {
		if n.IsLocal || n.Status == "revoked" {
			continue
		}
		for _, g := range n.Groups {
			if g == groupName {
				targets = append(targets, n.PeerName)
				break
			}
		}
	}
	return b.store.ApplyGroup(ctx, groupName, targets, dryRun)
}
