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
	"net/http"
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
	renewCheckMax       = time.Hour
	renewRetryMin       = 5 * time.Minute
	renewRetryMax       = time.Hour
	renewTimeout        = time.Minute
	startupRenewTimeout = 10 * time.Second
	renewCheckInterval  = 5 * time.Minute
	renewCheckMinGap    = 10 * time.Second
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
		Listen:            sc.Listen,
		PublicAddr:        sc.PublicAddrValue(),
		IssuerCertFile:    sc.CACertFile,
		IssuerKeyFile:     sc.CAKeyFile,
		CAFiles:           r.caFiles,
		StateFile:         sc.StateFile,
		CertValidity:      time.Duration(sc.CertDaysValue()) * 24 * time.Hour,
		PendingTTL:        sc.PendingTTLValue(),
		MaxPending:        sc.MaxPendingValue(),
		NamePattern:       sc.NamePatternValue(),
		DefaultGroups:     sc.DefaultGroups,
		ServerPeerName:    r.currentIdentity().PeerName,
		PublicTLS:         sc.PublicTLS,
		Revocations:       r.revocations,
		ClientConfig:      r.enrollClientConfig,
		PeerNameInUse:     r.peerNameInUse,
		OnApproved:        r.seedEnrolledNodeConfig,
		NodeConfigRenamer: r.nodeConfigRenamer(),
		OnCRL: func(der []byte, chain []*x509.Certificate) {
			if _, err := r.applyCRL(ctx, der, chain, "enroll-server"); err != nil {
				log.WithError(err).Warn("enroll: apply issued CRL failed")
			}
		},
	})
	if err != nil {
		return nil, err
	}
	r.enrollServer.Store(srv)
	if err := srv.Start(ctx); err != nil {
		r.enrollServer.Store(nil)
		return nil, err
	}
	if err := srv.ReconcileRevocationsFromHeldCRL(); err != nil {
		log.WithError(err).Warn("enroll: reconcile state after server start failed")
	}
	return srv, nil
}

// peerNameInUse reports whether peerName is announced in the mesh under a
// different peerID, so the enroll server does not hand out a name owned by an
// offline-issued node (registry entries are keyed by peername; newest wins).
func (r *nodeRuntime) peerNameInUse(peerName, peerID string) bool {
	if peerName == r.currentIdentity().PeerName {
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
	localID := r.currentIdentity()
	if cfg.P2P.ConfigSyncPeer == "" && localID.HasRole("config-admin") {
		cfg.P2P.ConfigSyncPeer = localID.PeerName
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
		err = r.withNodeYAMLLease(func() error {
			return enroll.WriteFileAtomic(dst, data, 0o600)
		})
		if err != nil {
			log.WithError(err).WithField("peername", rec.PeerName).Warn("enroll: seed node config failed")
			return
		}
		log.WithFields(log.Fields{"peername": rec.PeerName, "group": group}).Info("enroll: seeded node config from group template")
		if !r.currentIdentity().HasRole("config-admin") {
			log.Warn("enroll: this node lacks the config-admin role, so seeded configs are not distributed")
		}
		return
	}
}

// ─── renewal ─────────────────────────────────────────────────────────────────

func (r *nodeRuntime) canAutoRenewStartup() bool {
	if r == nil || r.cfg == nil || r.localCerts == nil {
		return false
	}
	if !r.cfg.Enroll.AutoRenewEnabled() || strings.TrimSpace(r.cfg.P2P.NodeKeyFile) == "" {
		return false
	}
	return len(r.currentIdentity().Roles) == 0
}

func (r *nodeRuntime) tryStartupRenewCheck(ctx context.Context) (bool, error) {
	return r.doRenewCertificateWithStatus(ctx, true, startupRenewTimeout)
}

func (r *nodeRuntime) certRenewLoop(ctx context.Context) {
	if r.localCerts == nil {
		return
	}
	localID := r.currentIdentity()
	if len(localID.Roles) > 0 {
		log.WithField("roles", localID.Roles).Info("enroll: auto-renew disabled for certificates with roles; renew them offline")
		return
	}
	renewScheduler{
		now:           time.Now,
		sleep:         sleepCtx,
		sleepWake:     sleepCtxWake,
		wake:          r.certRenewWakeCh,
		leaf:          r.localCerts.Leaf,
		renew:         r.renewCertificate,
		check:         r.checkAndRenewCertificate,
		checkInterval: renewCheckInterval,
		minCheckGap:   renewCheckMinGap,
	}.run(ctx)
}

// renewScheduler decides when to renew. Its clock, sleep and renew steps are
// injected so the multi-week schedule can be tested with a fake clock.
type renewScheduler struct {
	now           func() time.Time
	sleep         func(context.Context, time.Duration) bool
	sleepWake     func(context.Context, time.Duration, <-chan struct{}) (woken bool, ok bool)
	wake          <-chan struct{}
	leaf          func() *x509.Certificate
	renew         func(context.Context) error
	check         func(context.Context) error
	checkInterval time.Duration
	minCheckGap   time.Duration
}

// renewAt is 2/3 into the certificate lifetime.
func renewAt(leaf *x509.Certificate) time.Time {
	return leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 2 / 3)
}

func (s renewScheduler) run(ctx context.Context) {
	if s.check != nil || s.wake != nil {
		s.runWithCheck(ctx)
		return
	}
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

func (s renewScheduler) runWithCheck(ctx context.Context) {
	backoff := renewRetryMin
	checkInterval := s.checkInterval
	if checkInterval <= 0 {
		checkInterval = renewCheckInterval
	}
	minGap := s.minCheckGap
	if minGap <= 0 {
		minGap = renewCheckMinGap
	}
	sleepWake := s.sleepWake
	if sleepWake == nil {
		sleepWake = func(ctx context.Context, d time.Duration, _ <-chan struct{}) (bool, bool) {
			if s.sleep != nil {
				return false, s.sleep(ctx, d)
			}
			return false, sleepCtx(ctx, d)
		}
	}

	var (
		lastCheckAt   time.Time
		checkBackoff  time.Duration
		checkDisabled bool
		pendingWake   bool
		nextCheckAt   = s.now()
	)

	for {
		now := s.now()
		leaf := s.leaf()
		dueAt := renewAt(leaf)
		if !dueAt.After(now) {
			if err := s.renew(ctx); err != nil {
				log.WithError(err).WithField("not_after", leaf.NotAfter).Warn("enroll: certificate renewal failed; will retry")
				if _, ok := sleepWake(ctx, backoff, nil); !ok {
					return
				}
				backoff = min(backoff*2, renewRetryMax)
				continue
			}
			backoff = renewRetryMin
			lastCheckAt = s.now()
			checkBackoff = 0
			pendingWake = false
			nextCheckAt = lastCheckAt.Add(checkInterval)
			if !renewAt(s.leaf()).After(s.now()) {
				log.WithField("not_after", s.leaf().NotAfter).Warn("enroll: renewed certificate is already due for renewal; check enroll_server.cert_days and clock skew")
				if _, ok := sleepWake(ctx, renewRetryMin, nil); !ok {
					return
				}
			}
			continue
		}

		if s.check != nil && !checkDisabled {
			shouldCheck := !now.Before(nextCheckAt) ||
				(pendingWake && checkBackoff == 0 && (lastCheckAt.IsZero() || !now.Before(lastCheckAt.Add(minGap))))
			if shouldCheck {
				pendingWake = false
				lastCheckAt = now
				err := s.check(ctx)
				if err == nil {
					checkBackoff = 0
					backoff = renewRetryMin
					nextCheckAt = s.now().Add(checkInterval)
					continue
				}
				var httpErr *enroll.HTTPError
				if errors.As(err, &httpErr) && httpErr.Status == http.StatusNotFound {
					checkDisabled = true
					log.WithError(err).Debug("enroll: /v1/renew-check unsupported by server; falling back to periodic renewal")
					continue
				}
				if checkBackoff == 0 {
					checkBackoff = renewRetryMin
				} else {
					checkBackoff = min(checkBackoff*2, renewRetryMax)
				}
				nextCheckAt = s.now().Add(checkBackoff)
				log.WithError(err).WithField("retry_in", checkBackoff).Warn("enroll: certificate renewal check failed; will retry")
				continue
			}
		}

		wait := min(dueAt.Sub(now), renewCheckMax)
		var wakeCh <-chan struct{}
		if s.check != nil && !checkDisabled {
			target := nextCheckAt
			if pendingWake && checkBackoff == 0 && !lastCheckAt.IsZero() {
				earliest := lastCheckAt.Add(minGap)
				if earliest.Before(target) {
					target = earliest
				}
			}
			if d := target.Sub(now); d > 0 && d < wait {
				wait = d
			} else if d <= 0 {
				wait = min(minGap, wait)
			}
			if !pendingWake {
				wakeCh = s.wake
			}
		}
		if wait <= 0 {
			wait = time.Millisecond
		}
		woken, ok := sleepWake(ctx, wait, wakeCh)
		if !ok {
			return
		}
		if woken {
			pendingWake = true
		}
	}
}

func (r *nodeRuntime) renewCertificate(ctx context.Context) error {
	_, err := r.doRenewCertificateWithStatus(ctx, false, renewTimeout)
	return err
}

func (r *nodeRuntime) checkAndRenewCertificate(ctx context.Context) error {
	_, err := r.doRenewCertificateWithStatus(ctx, true, renewTimeout)
	return err
}

func (r *nodeRuntime) doRenewCertificateWithStatus(ctx context.Context, checkOnly bool, rpcTimeout time.Duration) (bool, error) {
	r.renewMu.Lock()
	defer r.renewMu.Unlock()

	if r.localCerts == nil {
		return false, fmt.Errorf("local certificate holder is not initialized")
	}
	_, caCerts, err := pki.LoadCertPool(r.caFiles)
	if err != nil {
		return false, err
	}
	localID := r.currentIdentity()
	peerID := localID.PeerID
	if r.host != nil {
		peerID = r.host.ID().String()
	}
	csr, err := pki.CreateCSR(r.cfg.P2P.NodeKeyFile, localID.PeerName, nil, peerID, nil)
	if err != nil {
		return false, err
	}
	rawKey, err := pki.LoadPrivateKeyFile(r.cfg.P2P.NodeKeyFile)
	if err != nil {
		return false, err
	}
	signer, ok := rawKey.(crypto.Signer)
	if !ok {
		return false, fmt.Errorf("node key %T cannot sign", rawKey)
	}
	req, err := enroll.SignRenewRequest(signer, r.localCerts.CertPEM(), csr, r.cfg.Enroll.ServerPeerName, time.Now())
	if err != nil {
		return false, err
	}
	client := enroll.NewRenewClient(r.cfg.Enroll.Server, r.cfg.Enroll.ServerPeerName, caCerts, r.cfg.Enroll.TLS)
	if rpcTimeout <= 0 {
		rpcTimeout = renewTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	var bundle *enroll.Bundle
	if checkOnly {
		bundle, err = client.RenewCheck(reqCtx, req)
		if err != nil {
			return false, err
		}
		if bundle == nil {
			return false, nil
		}
	} else {
		bundle, err = client.Renew(reqCtx, req)
		if err != nil {
			return false, err
		}
	}
	verifyOpts := pki.VerifyOptions{CAFiles: r.caFiles, Revocations: r.revocations}
	current := r.localCerts.Leaf()
	localSerial := ""
	if current != nil {
		localSerial = current.SerialNumber.String()
	}
	newIdentity, leaf, err := enroll.CheckRenewLeafBeforeInstall(bundle, localID.PeerName, localSerial, peerID, verifyOpts)
	if err != nil {
		return false, err
	}
	result, err := pki.VerifyCertificatePEM([]byte(bundle.CertPEM), verifyOpts)
	if err != nil {
		return false, fmt.Errorf("renewed certificate: %w", err)
	}
	_ = leaf
	groupsChanged := !equalStringSlices(result.Identity.Groups, localID.Groups)
	peerNameChanged := newIdentity.PeerName != localID.PeerName
	wasRevoked := current != nil && r.revocations != nil && r.revocations.IsRevoked(current)
	if !wasRevoked && current != nil && len(bundle.CRLs) > 0 {
		wasRevoked = verifiedBundleCRLsRevokeCert(bundle.CRLs, r.caFiles, current)
	}
	now := time.Now()
	if !result.Identity.NotAfter.After(now) {
		return false, fmt.Errorf("renewed certificate is already expired")
	}
	if current != nil && result.Identity.Serial == current.SerialNumber.String() {
		return false, fmt.Errorf("renewed certificate has the same serial")
	}
	if current != nil && result.Identity.NotAfter.Before(current.NotAfter) && !wasRevoked {
		return false, fmt.Errorf("renewed certificate does not extend the current one")
	}
	if result.Identity.PeerID != peerID {
		return false, fmt.Errorf("renewed certificate identity peerid does not match %s", peerID)
	}
	certFile := r.localCerts.CertFile()
	previous, err := os.ReadFile(certFile)
	if err != nil {
		return false, err
	}
	if err := enroll.WriteFileAtomic(certFile, []byte(bundle.CertPEM), 0o600); err != nil {
		return false, err
	}
	if err := r.localCerts.Reload(); err != nil {
		_ = enroll.WriteFileAtomic(certFile, previous, 0o600)
		return false, fmt.Errorf("reload renewed certificate: %w", err)
	}
	newID := result.Identity
	newID.PeerID = peerID
	r.updateLocalIdentity(newID)

	for _, blob := range bundle.CRLs {
		der, chain, err := pki.DecodeCRLBundle([]byte(blob.CRLPEM + blob.IssuerChainPEM))
		if err == nil {
			_, err = r.applyCRL(ctx, der, chain, "enroll-renew")
		}
		if err != nil {
			log.WithError(err).Debug("enroll: CRL from renewal rejected")
		}
	}
	wasRevoked = wasRevoked || (current != nil && r.revocations != nil && r.revocations.IsRevoked(current))
	if groupsChanged || wasRevoked || peerNameChanged {
		log.WithFields(log.Fields{
			"old_groups":  localID.Groups,
			"new_groups":  result.Identity.Groups,
			"was_revoked": wasRevoked,
		}).Info("enroll: certificate updated on renewal; applying new identity live")
		r.registerSelf()
		if r.host != nil {
			peers := r.host.Network().Peers()
			for _, pid := range peers {
				_ = r.host.Network().ClosePeer(pid)
			}
			r.clearPeerDialBackoff(peers...)
		}
		r.clearBootDialBackoff()
		r.enforcePolicy(ctx)
		r.triggerBootRefresh(bootRefreshAnnounceNow)
	}
	if r.memberSyncMgr != nil {
		r.memberSyncMgr.TriggerAnnounce(ctx, true)
	}
	log.WithField("not_after", result.Identity.NotAfter).Info("enroll: certificate renewed")
	return true, nil
}

func verifiedBundleCRLsRevokeCert(blobs []enroll.CRLBlob, caFiles []string, cert *x509.Certificate) bool {
	roots, _, err := pki.LoadCertPool(caFiles)
	if err != nil {
		return false
	}
	scratch := pki.NewCRLSet()
	for _, blob := range blobs {
		der, chain, err := pki.DecodeCRLBundle([]byte(blob.CRLPEM + blob.IssuerChainPEM))
		if err != nil {
			continue
		}
		_, _ = scratch.Add(der, chain, roots)
	}
	return scratch.IsRevoked(cert)
}

func sleepCtxWake(ctx context.Context, d time.Duration, wake <-chan struct{}) (woken bool, ok bool) {
	if ctx.Err() != nil {
		return false, false
	}
	if wake != nil {
		select {
		case <-wake:
			if ctx.Err() != nil {
				return false, false
			}
			return true, true
		default:
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false, false
	case <-wake:
		if ctx.Err() != nil {
			return false, false
		}
		return true, true
	case <-timer.C:
		if ctx.Err() != nil {
			return false, false
		}
		return false, true
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	_, ok := sleepCtxWake(ctx, d, nil)
	return ok
}
