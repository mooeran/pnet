package service

// crl.go — runtime CRL handling: seeding from crl_files and the CRL cache,
// applying CRLs learned from member-sync or the local enroll server, and
// member-sync gossip of CRLs.

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pnet/config"
	"pnet/enroll"
	"pnet/pki"

	"github.com/libp2p/go-libp2p/core/network"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	log "github.com/sirupsen/logrus"
)

// loadInitialCRLs seeds set from policy.crl_files (so offline CRLs also
// propagate via gossip) and from the persisted CRL cache. Failures only log:
// file-based CRL checks keep working regardless.
func loadInitialCRLs(cfg *config.Config, set *pki.CRLSet) {
	roots, caCerts, err := pki.LoadCertPool(cfg.P2P.CAFiles)
	if err != nil {
		log.WithError(err).Warn("crl: load ca files failed; runtime CRLs disabled until restart")
		return
	}
	for _, path := range cfg.P2P.Policy.CRLFiles {
		der, err := pki.ReadCRLFile(path)
		if err != nil {
			continue // reported by the file-based verifier
		}
		issuer, err := pki.FindIssuer(der, caCerts)
		if err != nil {
			log.WithError(err).WithField("crl", path).Debug("crl: crl file not gossiped")
			continue
		}
		if _, err := set.Add(der, []*x509.Certificate{issuer}, roots); err != nil {
			log.WithError(err).WithField("crl", path).Warn("crl: crl file rejected")
		}
	}
	dir := cfg.P2P.CRLCacheDirValue()
	if dir == "" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".pem") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		der, chain, err := pki.DecodeCRLBundle(data)
		if err == nil {
			_, err = set.Add(der, chain, roots)
		}
		if err != nil {
			log.WithError(err).WithField("file", path).Warn("crl: cached CRL rejected")
		}
	}
}

// applyCRL verifies and stores a CRL. When it is newer than what we hold it is
// persisted, peers it revokes are disconnected, and member-sync gossips it.
func (r *nodeRuntime) applyCRL(ctx context.Context, crlDER []byte, chain []*x509.Certificate, source string) (bool, error) {
	if r.revocations == nil {
		return false, nil
	}
	roots, _, err := pki.LoadCertPool(r.caFiles)
	if err != nil {
		return false, err
	}
	updated, err := r.revocations.Add(crlDER, chain, roots)
	if err != nil || !updated {
		return updated, err
	}
	log.WithField("source", source).Info("crl: applied newer CRL")
	r.persistCRL(crlDER, chain)
	if srv := r.enrollServer.Load(); srv != nil {
		if err := srv.ReconcileRevocationsFromHeldCRL(); err != nil {
			log.WithError(err).Warn("crl: reconcile enroll state after CRL apply failed")
		}
	}
	r.disconnectRevokedPeers()
	if r.memberSyncMgr != nil {
		r.memberSyncMgr.queueConnectedPeerSyncs(ctx)
	}
	return true, nil
}

func (r *nodeRuntime) persistCRL(crlDER []byte, chain []*x509.Certificate) {
	dir := r.cfg.P2P.CRLCacheDirValue()
	if dir == "" {
		return
	}
	name, err := pki.CRLCacheFileName(crlDER)
	if err != nil {
		return
	}
	raw := make([][]byte, 0, len(chain))
	for _, cert := range chain {
		raw = append(raw, cert.Raw)
	}
	if err := enroll.WriteFileAtomic(filepath.Join(dir, name), pki.EncodeCRLBundle(crlDER, raw), 0o644); err != nil {
		log.WithError(err).WithField("dir", dir).Warn("crl: persist CRL cache failed")
	}
}

// disconnectRevokedPeers drops live connections whose certificate became
// revoked; reconnects are refused by the transport verifiers.
func (r *nodeRuntime) disconnectRevokedPeers() {
	r.paths.enforcePolicy(false)
	if r.host == nil || r.verifiedPeers == nil {
		return
	}
	for _, peerID := range r.host.Network().Peers() {
		identity, ok := r.verifiedPeers.VerifiedIdentity(peerID)
		if !ok || !r.revocations.IsSerialRevoked(identity.Serial) {
			continue
		}
		r.peerLogEntry(peerID).Warn("crl: closing connection to revoked peer")
		r.clearVerifiedPeerIdentity(peerID)
		_ = r.host.Network().ClosePeer(peerID)
	}
	if r.localCerts != nil && r.revocations.IsRevoked(r.localCerts.Leaf()) {
		log.WithField("peername", r.currentIdentity().PeerName).Warn("crl: this node's own certificate is revoked; triggering renewal check")
		r.triggerCertRenewCheck()
	}
}

// ─── member-sync gossip ──────────────────────────────────────────────────────

func (gm *memberSyncManager) crlDigests() []CRLDigest {
	if gm == nil || gm.runtime == nil {
		return nil
	}
	entries := gm.runtime.revocations.Entries()
	if len(entries) == 0 {
		return nil
	}
	out := make([]CRLDigest, 0, len(entries))
	for _, entry := range entries {
		sum := sha256.Sum256(entry.DER)
		out = append(out, CRLDigest{Issuer: entry.IssuerKey, Number: entry.Number.String(), Hash: sum[:]})
	}
	return out
}

func (gm *memberSyncManager) needsCRLFetch(remote CRLDigest) bool {
	if gm.runtime == nil || gm.runtime.revocations == nil {
		return false
	}
	remoteNumber, ok := new(big.Int).SetString(remote.Number, 10)
	if !ok {
		return false
	}
	local, ok := gm.runtime.revocations.Get(remote.Issuer)
	return !ok || remoteNumber.Cmp(local.Number) > 0
}

func (gm *memberSyncManager) enqueueCRLFetch(peerID libp2ppeer.ID, digest CRLDigest) bool {
	task := memberFetchTask{key: "crl|" + peerID.String() + "|" + digest.Issuer, peerID: peerID, crlDigest: &digest}
	return gm.enqueueFetchTask(task)
}

// processCRLFetchTask is not retried on failure: the digest stays in the
// peer's summary, so the next sync round fetches it again.
func (gm *memberSyncManager) processCRLFetchTask(ctx context.Context, peerID libp2ppeer.ID, digest CRLDigest) {
	if !gm.needsCRLFetch(digest) {
		return
	}
	resp, err := gm.fetchCRLFromPeer(ctx, peerID, digest)
	if err != nil {
		gm.runtime.peerLogEntry(peerID).WithError(err).Debug("member-sync: fetch CRL failed")
		return
	}
	if resp == nil || !resp.Found {
		return
	}
	chain, err := pki.ParseCertificateDERs(resp.IssuerChain)
	if err == nil {
		_, err = gm.runtime.applyCRL(ctx, resp.CRL, chain, "member-sync:"+peerID.String())
	}
	if err != nil {
		gm.runtime.peerLogEntry(peerID).WithError(err).Warn("member-sync: CRL rejected")
	}
}

func (gm *memberSyncManager) fetchCRLFromPeer(ctx context.Context, peerID libp2ppeer.ID, digest CRLDigest) (*CRLFetchResponse, error) {
	ctx2, cancel := context.WithTimeout(ctx, syncStreamTimeout)
	defer cancel()
	stream, err := gm.runtime.host.NewStream(ctx2, peerID, ProtoCRLFetch)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(syncStreamTimeout))
	if err := json.NewEncoder(stream).Encode(CRLFetchRequest{Issuer: digest.Issuer}); err != nil {
		return nil, err
	}
	var resp CRLFetchResponse
	if err := json.NewDecoder(stream).Decode(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (gm *memberSyncManager) handleCRLFetchStream(stream network.Stream) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(syncStreamTimeout))
	if err := gm.authorizeStreamPeer(stream); err != nil {
		log.WithError(err).Debug("member-sync: reject CRL fetch")
		return
	}
	var req CRLFetchRequest
	if err := json.NewDecoder(stream).Decode(&req); err != nil {
		log.WithError(err).Debug("member-sync: decode CRL fetch request failed")
		return
	}
	var resp CRLFetchResponse
	if entry, ok := gm.runtime.revocations.Get(req.Issuer); ok {
		resp = CRLFetchResponse{Found: true, CRL: entry.DER, IssuerChain: entry.IssuerChain}
	}
	if err := json.NewEncoder(stream).Encode(resp); err != nil {
		log.WithError(err).Debug("member-sync: encode CRL fetch response failed")
	}
}
