package service

// enroll.go hosts the enroll server inside the node and runs automatic
// certificate renewal for enrolled nodes.

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pnet/config"
	"pnet/enroll"
	"pnet/pki"

	manet "github.com/multiformats/go-multiaddr/net"
	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
)

const (
	renewCheckMax = time.Hour
	renewRetryMin = 5 * time.Minute
	renewRetryMax = time.Hour
	renewTimeout  = time.Minute
	// groupTemplateDir under p2p.config_dir holds <group>.yml files copied to
	// <peername>.yml when a node of that group is approved.
	groupTemplateDir = "_groups"
)

func startEnrollServer(ctx context.Context, r *nodeRuntime) (*enroll.Server, error) {
	sc := r.cfg.EnrollServer
	if host, _, _ := net.SplitHostPort(sc.PublicAddrValue()); host == "" || net.ParseIP(host).IsUnspecified() {
		log.WithField("public_addr", sc.PublicAddrValue()).Warn("enroll: set enroll_server.public_addr; join tokens embed this address")
	}
	srv, err := enroll.NewServer(enroll.ServerOptions{
		Listen:         sc.Listen,
		PublicAddr:     sc.PublicAddrValue(),
		IssuerCertFile: sc.CACertFile,
		IssuerKeyFile:  sc.CAKeyFile,
		CAFiles:        r.caFiles,
		StateFile:      sc.StateFile,
		CertValidity:   time.Duration(sc.CertDaysValue()) * 24 * time.Hour,
		PendingTTL:     sc.PendingTTLValue(),
		MaxPending:     sc.MaxPendingValue(),
		NamePattern:    sc.NamePatternValue(),
		DefaultGroups:  sc.DefaultGroups,
		ServerPeerName: r.identity.PeerName,
		PublicTLS:      sc.PublicTLS,
		Revocations:    r.revocations,
		ClientConfig:   r.enrollClientConfig,
		PeerNameInUse:  r.peerNameInUse,
		OnApproved:     r.seedEnrolledNodeConfig,
		OnCRL: func(der []byte, chain []*x509.Certificate) {
			if _, err := r.applyCRL(ctx, der, chain, "enroll-server"); err != nil {
				log.WithError(err).Warn("enroll: apply issued CRL failed")
			}
		},
	})
	if err != nil {
		return nil, err
	}
	if err := srv.Start(ctx); err != nil {
		return nil, err
	}
	return srv, nil
}

// peerNameInUse reports whether peerName is announced in the mesh under a
// different peerID, so the enroll server does not hand out a name owned by an
// offline-issued node (registry entries are keyed by peername; newest wins).
func (r *nodeRuntime) peerNameInUse(peerName, peerID string) bool {
	if peerName == r.identity.PeerName {
		return true
	}
	if rec, ok := r.registry.get(peerName); ok && rec.PeerID != peerID {
		return true
	}
	if gm := r.memberSyncMgr; gm != nil {
		gm.regMu.RLock()
		rec, ok := gm.regCache[peerName]
		gm.regMu.RUnlock()
		if ok && rec.Record.PeerID != peerID {
			return true
		}
	}
	return false
}

// enrollClientConfig renders the bootstrap pnet.yml for a newly approved
// node: the optional template plus whatever is needed to reach this mesh.
func (r *nodeRuntime) enrollClientConfig(peerName string, groups []string) ([]byte, error) {
	var cfg config.Config
	if path := r.cfg.EnrollServer.ClientTemplateFile; path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read client template: %w", err)
		}
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("parse client template: %w", err)
		}
	}
	// Identity material and enrollment settings are always set by the client.
	cfg.P2P.CAFiles = nil
	cfg.P2P.NodeCertFile = ""
	cfg.P2P.NodeKeyFile = ""
	cfg.Enroll = config.EnrollConfig{}
	cfg.EnrollServer = config.EnrollServerConfig{}
	if len(cfg.P2P.BootAddrs) == 0 {
		cfg.P2P.BootAddrs = r.enrollBootAddrs()
	}
	if len(cfg.P2P.BootAddrs) == 0 {
		return nil, fmt.Errorf("no boot address for clients; set enroll_server.boot_addrs or p2p.external_addrs")
	}
	if cfg.P2P.ConfigSyncPeer == "" && r.identity.HasRole("config-admin") {
		cfg.P2P.ConfigSyncPeer = r.identity.PeerName
	}
	if cfg.P2P.Obfs == nil && !r.cfg.P2P.ObfsEnabled() {
		disabled := false
		cfg.P2P.Obfs = &disabled
	}
	if cfg.P2P.ObfsKey == "" {
		cfg.P2P.ObfsKey = r.cfg.P2P.ObfsKey
	}
	return yaml.Marshal(&cfg)
}

func (r *nodeRuntime) enrollBootAddrs() []string {
	if len(r.cfg.EnrollServer.BootAddrs) > 0 {
		return append([]string(nil), r.cfg.EnrollServer.BootAddrs...)
	}
	suffix := "/p2p/" + r.host.ID().String()
	var out []string
	seen := make(map[string]struct{})
	for _, addr := range r.announcedAddrs(nil) {
		s := addr.String()
		if manet.IsIPLoopback(addr) || manet.IsIPUnspecified(addr) || strings.Contains(s, "/p2p-circuit") {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s+suffix)
	}
	return out
}

// seedEnrolledNodeConfig copies config_dir/_groups/<group>.yml to
// config_dir/<peername>.yml for the first matching group, unless the node
// already has a config file. The config-admin publish loop distributes it.
func (r *nodeRuntime) seedEnrolledNodeConfig(rec enroll.NodeRecord) {
	dir := r.cfg.P2P.ConfigDir
	if dir == "" || rec.PeerName == "" || filepath.Base(rec.PeerName) != rec.PeerName || strings.Contains(rec.PeerName, "..") {
		return
	}
	dst := filepath.Join(dir, rec.PeerName+".yml")
	if _, err := os.Stat(dst); err == nil || !errors.Is(err, os.ErrNotExist) {
		return
	}
	for _, group := range rec.Groups {
		if filepath.Base(group) != group || strings.Contains(group, "..") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, groupTemplateDir, group+".yml"))
		if err != nil {
			continue
		}
		if err := enroll.WriteFileAtomic(dst, data, 0o600); err != nil {
			log.WithError(err).WithField("peername", rec.PeerName).Warn("enroll: seed node config failed")
			return
		}
		log.WithFields(log.Fields{"peername": rec.PeerName, "group": group}).Info("enroll: seeded node config from group template")
		if !r.identity.HasRole("config-admin") {
			log.Warn("enroll: this node lacks the config-admin role, so seeded configs are not distributed")
		}
		return
	}
}

// ─── renewal ─────────────────────────────────────────────────────────────────

func (r *nodeRuntime) certRenewLoop(ctx context.Context) {
	if r.localCerts == nil {
		return
	}
	if len(r.identity.Roles) > 0 {
		log.WithField("roles", r.identity.Roles).Info("enroll: auto-renew disabled for certificates with roles; renew them offline")
		return
	}
	renewScheduler{
		now:   time.Now,
		sleep: sleepCtx,
		leaf:  r.localCerts.Leaf,
		renew: r.renewCertificate,
	}.run(ctx)
}

// renewScheduler decides when to renew. Its clock, sleep and renew steps are
// injected so the multi-week schedule can be tested with a fake clock.
type renewScheduler struct {
	now   func() time.Time
	sleep func(context.Context, time.Duration) bool
	leaf  func() *x509.Certificate
	renew func(context.Context) error
}

// renewAt is 2/3 into the certificate lifetime.
func renewAt(leaf *x509.Certificate) time.Time {
	return leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 2 / 3)
}

func (s renewScheduler) run(ctx context.Context) {
	backoff := renewRetryMin
	for {
		leaf := s.leaf()
		if wait := renewAt(leaf).Sub(s.now()); wait > 0 {
			// Re-evaluate periodically: the cert file may be replaced out of band.
			if !s.sleep(ctx, min(wait, renewCheckMax)) {
				return
			}
			continue
		}
		if err := s.renew(ctx); err != nil {
			log.WithError(err).WithField("not_after", leaf.NotAfter).Warn("enroll: certificate renewal failed; will retry")
			if !s.sleep(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, renewRetryMax)
			continue
		}
		backoff = renewRetryMin
		// A renewed certificate that is already due (very short cert_days or
		// clock skew against the server) must not turn this into a busy loop.
		if !renewAt(s.leaf()).After(s.now()) {
			log.WithField("not_after", s.leaf().NotAfter).Warn("enroll: renewed certificate is already due for renewal; check enroll_server.cert_days and clock skew")
			if !s.sleep(ctx, renewRetryMin) {
				return
			}
		}
	}
}

func (r *nodeRuntime) renewCertificate(ctx context.Context) error {
	_, caCerts, err := pki.LoadCertPool(r.caFiles)
	if err != nil {
		return err
	}
	peerID := r.host.ID().String()
	csr, err := pki.CreateCSR(r.cfg.P2P.NodeKeyFile, r.identity.PeerName, nil, peerID, nil)
	if err != nil {
		return err
	}
	rawKey, err := pki.LoadPrivateKeyFile(r.cfg.P2P.NodeKeyFile)
	if err != nil {
		return err
	}
	signer, ok := rawKey.(crypto.Signer)
	if !ok {
		return fmt.Errorf("node key %T cannot sign", rawKey)
	}
	req, err := enroll.SignRenewRequest(signer, r.localCerts.CertPEM(), csr, r.cfg.Enroll.ServerPeerName, time.Now())
	if err != nil {
		return err
	}
	client := enroll.NewRenewClient(r.cfg.Enroll.Server, r.cfg.Enroll.ServerPeerName, caCerts, r.cfg.Enroll.TLS)
	reqCtx, cancel := context.WithTimeout(ctx, renewTimeout)
	defer cancel()
	bundle, err := client.Renew(reqCtx, req)
	if err != nil {
		return err
	}
	// Verify against our own trust anchors and CRLs, not the bundle's CA list.
	result, err := pki.VerifyCertificatePEM([]byte(bundle.CertPEM), pki.VerifyOptions{
		CAFiles:     r.caFiles,
		Revocations: r.revocations,
	})
	if err != nil {
		return fmt.Errorf("renewed certificate: %w", err)
	}
	if current := r.localCerts.Leaf(); current != nil && !result.Identity.NotAfter.After(current.NotAfter) {
		return fmt.Errorf("renewed certificate does not extend the current one")
	}
	if result.Identity.PeerName != r.identity.PeerName || result.Identity.PeerID != peerID {
		return fmt.Errorf("renewed certificate identity %s/%s does not match %s/%s", result.Identity.PeerName, result.Identity.PeerID, r.identity.PeerName, peerID)
	}
	certFile := r.localCerts.CertFile()
	previous, err := os.ReadFile(certFile)
	if err != nil {
		return err
	}
	if err := enroll.WriteFileAtomic(certFile, []byte(bundle.CertPEM), 0o600); err != nil {
		return err
	}
	if err := r.localCerts.Reload(); err != nil {
		_ = enroll.WriteFileAtomic(certFile, previous, 0o600)
		return fmt.Errorf("reload renewed certificate: %w", err)
	}
	for _, blob := range bundle.CRLs {
		der, chain, err := pki.DecodeCRLBundle([]byte(blob.CRLPEM + blob.IssuerChainPEM))
		if err == nil {
			_, err = r.applyCRL(ctx, der, chain, "enroll-renew")
		}
		if err != nil {
			log.WithError(err).Debug("enroll: CRL from renewal rejected")
		}
	}
	if !equalStringSlices(result.Identity.Groups, r.identity.Groups) {
		log.WithFields(log.Fields{"old": r.identity.Groups, "new": result.Identity.Groups}).Warn("enroll: groups changed on renewal; restart to apply them locally")
	}
	if r.memberSyncMgr != nil {
		r.memberSyncMgr.TriggerAnnounce(ctx, true)
	}
	log.WithField("not_after", result.Identity.NotAfter).Info("enroll: certificate renewed")
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
