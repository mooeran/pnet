package enroll

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"pnet/pki"

	log "github.com/sirupsen/logrus"
)

const (
	crlValidity        = 7 * 24 * time.Hour
	crlRefreshInterval = 24 * time.Hour
	maintenanceTick    = time.Minute
	enrollRatePerMin   = 20
	maxPendingPerIP    = 5
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
	ErrInvalid  = errors.New("invalid argument")
)

// ServerOptions wires the enroll server into the hosting node.
type ServerOptions struct {
	Listen     string
	PublicAddr string
	// IssuerCertFile/IssuerKeyFile hold the online issuing CA. The cert file
	// may contain the issuer followed by its own chain.
	IssuerCertFile string
	IssuerKeyFile  string
	// CAFiles are the mesh trust anchors (the hosting node's p2p.ca_files).
	CAFiles        []string
	StateFile      string
	CertValidity   time.Duration
	PendingTTL     time.Duration
	MaxPending     int
	NamePattern    string
	DefaultGroups  []string
	ServerPeerName string
	// PublicTLS tells join tokens to dial HTTPS without verifying the outer
	// certificate. The server itself always speaks HTTP; this is for a TLS
	// terminator in front (Cloudflare, stunnel).
	PublicTLS bool
	// Revocations is consulted when authenticating renewals.
	Revocations *pki.CRLSet
	// ClientConfig renders the bootstrap config YAML for a new node.
	ClientConfig func(peerName string, groups []string) ([]byte, error)
	// PeerNameInUse reports whether peerName is held by a mesh member with a
	// different peerID. It covers members this server did not enroll (e.g.
	// issued offline), which the state file cannot see. Called under the
	// server lock; may be nil.
	PeerNameInUse func(peerName, peerID string) bool
	// OnApproved runs (outside the server lock) after a new node is approved.
	OnApproved func(NodeRecord)
	// OnCRL receives every newly signed CRL with its issuer chain.
	OnCRL func(crlDER []byte, issuerChain []*x509.Certificate)
	// NodeConfigRenamer renames config_dir/<peer>.yml during RenamePeer; nil skips file ops.
	NodeConfigRenamer NodeConfigRenamer
	// Clock overrides time.Now for tests; nil uses the wall clock.
	Clock func() time.Time
	// IssueSerial, when set, fixes leaf certificate serials from issueLocked (tests).
	IssueSerial func() *big.Int
}

// SignerCertificatePEM returns the PEM chain used to sign enroll HTTP responses.
func (s *Server) SignerCertificatePEM() string {
	return s.signerCertPEM
}

func (s *Server) now() time.Time {
	if s == nil || s.opts.Clock == nil {
		return time.Now()
	}
	return s.opts.Clock()
}

type Server struct {
	opts          ServerOptions
	issuer        *x509.Certificate
	issuerChain   []*x509.Certificate // issuer first; self-signed roots excluded
	issuerKey     crypto.PrivateKey
	caFilesPEM    []string
	roots         *x509.CertPool
	pinnedRoot    *x509.Certificate
	signerCertPEM string
	namePattern   *regexp.Regexp

	mu         sync.Mutex
	state      *State
	waiters    map[string]chan struct{}
	currentCRL []byte
	limiter    *ipLimiter

	httpSrv *http.Server
}

func NewServer(opts ServerOptions) (*Server, error) {
	if opts.CertValidity <= 0 {
		return nil, fmt.Errorf("enroll: certificate validity must be positive")
	}
	pattern, err := regexp.Compile(opts.NamePattern)
	if err != nil {
		return nil, fmt.Errorf("enroll: name pattern: %w", err)
	}
	issuerCerts, err := pki.LoadCertificateFile(opts.IssuerCertFile)
	if err != nil {
		return nil, fmt.Errorf("enroll: load issuer cert: %w", err)
	}
	issuerKey, err := pki.LoadPrivateKeyFile(opts.IssuerKeyFile)
	if err != nil {
		return nil, fmt.Errorf("enroll: load issuer key: %w", err)
	}
	issuer := issuerCerts[0]
	if !issuer.IsCA {
		return nil, fmt.Errorf("enroll: issuer certificate is not a CA")
	}
	edKey, ok := issuerKey.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("enroll: issuer key must be ed25519, got %T", issuerKey)
	}
	signer := crypto.Signer(edKey)
	if pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(issuer.PublicKey) {
		return nil, fmt.Errorf("enroll: issuer key does not match issuer certificate")
	}
	roots, rootCerts, err := pki.LoadCertPool(opts.CAFiles)
	if err != nil {
		return nil, fmt.Errorf("enroll: load ca files: %w", err)
	}
	if len(rootCerts) == 0 {
		return nil, fmt.Errorf("enroll: ca_files contain no certificates")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range issuerCerts[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := issuer.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, fmt.Errorf("enroll: issuer does not chain to ca_files: %w", err)
	}
	var chain []*x509.Certificate
	for _, cert := range issuerCerts {
		if !isSelfSigned(cert) {
			chain = append(chain, cert)
		}
	}
	if isSelfSigned(issuer) {
		log.Warn("enroll: issuing with the root CA key online; prefer an intermediate CA (pnet cert gen-intermediate-ca --max-path-len 0)")
	}
	caFilesPEM := make([]string, 0, len(opts.CAFiles))
	for _, path := range opts.CAFiles {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("enroll: read ca file %s: %w", path, err)
		}
		caFilesPEM = append(caFilesPEM, string(data))
	}
	st, err := loadState(opts.StateFile)
	if err != nil {
		return nil, err
	}
	signerCerts := append([]*x509.Certificate{}, chain...)
	if len(signerCerts) == 0 || !signerCerts[len(signerCerts)-1].Equal(rootCerts[0]) {
		signerCerts = append(signerCerts, rootCerts[0])
	}
	return &Server{
		opts:          opts,
		issuer:        issuer,
		issuerChain:   chain,
		issuerKey:     issuerKey,
		caFilesPEM:    caFilesPEM,
		roots:         roots,
		pinnedRoot:    rootCerts[0],
		signerCertPEM: string(pki.EncodeCertsPEM(signerCerts...)),
		namePattern:   pattern,
		state:         st,
		waiters:       make(map[string]chan struct{}),
		limiter:       newIPLimiter(enrollRatePerMin, time.Minute),
	}, nil
}

func isSelfSigned(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(cert) == nil
}

// Start listens on opts.Listen and serves until ctx is done.
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.opts.Listen)
	if err != nil {
		return fmt.Errorf("enroll: listen %s: %w", s.opts.Listen, err)
	}
	return s.Serve(ctx, ln)
}

// Serve serves plain HTTP on ln until ctx is done.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.publishInitialCRL()
	mux := http.NewServeMux()
	mux.HandleFunc(PathEnroll, s.handleEnroll)
	mux.HandleFunc(PathEnrollStatus, s.handleStatus)
	mux.HandleFunc(PathRenew, s.handleRenew)
	mux.HandleFunc(PathRenewCheck, s.handleRenewCheck)
	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      maxPollWait + 15*time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          nil,
	}
	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.WithError(err).Warn("enroll: server stopped unexpectedly")
		}
	}()
	go s.maintenanceLoop(ctx)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.httpSrv.Shutdown(shutdownCtx)
	}()
	log.WithFields(log.Fields{
		"listen":      ln.Addr().String(),
		"public_addr": s.opts.PublicAddr,
		"ca":          CAFingerprint(s.pinnedRoot),
	}).Info("enroll: server started")
	return nil
}

// JoinToken renders a join token for this server; authKey may be empty.
func (s *Server) JoinToken(authKey string) string {
	return Token{
		Server:         s.opts.PublicAddr,
		CAFingerprint:  CAFingerprint(s.pinnedRoot),
		ServerPeerName: s.opts.ServerPeerName,
		AuthKey:        authKey,
		TLS:            s.opts.PublicTLS,
	}.String()
}

// ─── HTTP handlers ───────────────────────────────────────────────────────────

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	remoteIP := remoteHost(r.RemoteAddr)
	if !s.limiter.allow(remoteIP, time.Now()) {
		writeError(w, http.StatusTooManyRequests, "too many enroll requests")
		return
	}
	var req EnrollRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	csr, peerName, peerID, err := s.parseEnrollCSR(req.CSRPEM)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Hostname = truncate(req.Hostname, 128)
	req.OS = truncate(req.OS, 32)

	resp, status, approved, err := s.enroll(req, csr, peerName, peerID, remoteIP)
	if err != nil {
		writeError(w, status, err.Error())
		return
	}
	if approved != nil && s.opts.OnApproved != nil {
		s.opts.OnApproved(*approved)
	}
	s.writeEnroll(w, status, req.Nonce, resp)
}

func (s *Server) parseEnrollCSR(csrPEM string) (*x509.CertificateRequest, string, string, error) {
	csr, err := pki.ParseCSRPEM([]byte(csrPEM))
	if err != nil {
		return nil, "", "", err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", "", fmt.Errorf("csr signature: %w", err)
	}
	peerName := csr.Subject.CommonName
	// Peernames become file names under config_dir; refuse path syntax even
	// if a permissive name_pattern would allow it.
	if strings.ContainsAny(peerName, `/\`) || strings.Contains(peerName, "..") {
		return nil, "", "", fmt.Errorf("peername %q contains path characters", peerName)
	}
	if !s.namePattern.MatchString(peerName) {
		return nil, "", "", fmt.Errorf("peername %q does not match %s", peerName, s.namePattern.String())
	}
	if peerName == s.opts.ServerPeerName {
		return nil, "", "", fmt.Errorf("peername %q is reserved", peerName)
	}
	peerID, err := pki.PeerIDFromPublicKey(csr.PublicKey)
	if err != nil {
		return nil, "", "", fmt.Errorf("csr key: %w", err)
	}
	return csr, peerName, peerID, nil
}

// enroll decides between immediate issuance and a pending request.
func (s *Server) enroll(req EnrollRequest, csr *x509.CertificateRequest, peerName, peerID, remoteIP string) (*EnrollResponse, int, *NodeRecord, error) {
	if req.Nonce == 0 {
		return nil, http.StatusBadRequest, nil, fmt.Errorf("enroll nonce is required")
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	previous := s.state.clone()
	committed := false
	defer func() {
		if !committed {
			s.state = previous
		}
	}()

	existing := s.state.Nodes[peerName]
	if existing != nil && existing.PeerID == peerID {
		if existing.Status == NodeRevoked {
			return nil, http.StatusForbidden, nil, fmt.Errorf("peername %q has been revoked", peerName)
		}
		// Same key re-joining (lost cert, expired while offline): possession
		// of the enrolled key is sufficient.
		bundle, err := s.issueLocked(csr, peerName, peerID, existing.Groups, req.Hostname, req.OS, true, "", "")
		if err != nil {
			return nil, http.StatusInternalServerError, nil, err
		}
		if err := s.saveLocked(); err != nil {
			return nil, http.StatusInternalServerError, nil, err
		}
		log.WithFields(log.Fields{"peername": peerName, "peerid": peerID}).Info("enroll: re-issued certificate for known key")
		committed = true
		return &EnrollResponse{Status: StatusApproved, Bundle: bundle}, http.StatusOK, nil, nil
	}

	if strings.TrimSpace(req.AuthKey) != "" {
		key := s.findAuthKeyLocked(req.AuthKey)
		if key == nil || !key.Usable(now) {
			return nil, http.StatusForbidden, nil, fmt.Errorf("invalid or expired auth key")
		}
		if existing != nil {
			return nil, http.StatusConflict, nil, fmt.Errorf("peername %q is already enrolled with another key; ask an admin to approve with --force", peerName)
		}
		if s.externalNameConflictLocked(peerName, peerID) {
			return nil, http.StatusConflict, nil, fmt.Errorf("peername %q is used by another mesh member; ask an admin to approve with --force", peerName)
		}
		groups := key.Groups
		if len(groups) == 0 {
			groups = s.opts.DefaultGroups
		}
		bundle, err := s.issueLocked(csr, peerName, peerID, groups, req.Hostname, req.OS, true, "", "")
		if err != nil {
			return nil, http.StatusInternalServerError, nil, err
		}
		key.Uses++
		if err := s.saveLocked(); err != nil {
			return nil, http.StatusInternalServerError, nil, err
		}
		log.WithFields(log.Fields{"peername": peerName, "peerid": peerID, "authkey": key.ID}).Info("enroll: approved by auth key")
		committed = true
		record := *s.state.Nodes[peerName]
		return &EnrollResponse{Status: StatusApproved, Bundle: bundle}, http.StatusOK, &record, nil
	}

	pollToken, err := randomHex(32)
	if err != nil {
		return nil, http.StatusInternalServerError, nil, err
	}
	// A repeated request from the same key replaces its own pending entry.
	for id, p := range s.state.Pending {
		if p.PeerID == peerID && p.Status == StatusPending {
			delete(s.state.Pending, id)
			s.notifyLocked(id)
		}
	}
	pendingTotal, pendingFromIP := 0, 0
	for _, p := range s.state.Pending {
		if p.Status != StatusPending {
			continue
		}
		pendingTotal++
		if p.RemoteAddr == remoteIP {
			pendingFromIP++
		}
	}
	if pendingTotal >= s.opts.MaxPending {
		return nil, http.StatusServiceUnavailable, nil, fmt.Errorf("too many pending requests")
	}
	if pendingFromIP >= maxPendingPerIP {
		return nil, http.StatusTooManyRequests, nil, fmt.Errorf("too many pending requests from %s", remoteIP)
	}
	id, err := randomHex(16)
	if err != nil {
		return nil, http.StatusInternalServerError, nil, err
	}
	p := &PendingRequest{
		ID:            id,
		Code:          VerificationCode(peerID),
		PeerName:      peerName,
		PeerID:        peerID,
		Hostname:      req.Hostname,
		OS:            req.OS,
		RemoteAddr:    remoteIP,
		CSRPEM:        req.CSRPEM,
		PollTokenHash: hashSecret(pollToken),
		Nonce:         req.Nonce,
		Status:        StatusPending,
		CreatedAt:     now,
		ExpiresAt:     now.Add(s.opts.PendingTTL),
	}
	s.state.Pending[id] = p
	if err := s.saveLocked(); err != nil {
		delete(s.state.Pending, id)
		return nil, http.StatusInternalServerError, nil, err
	}
	committed = true
	log.WithFields(log.Fields{
		"peername": peerName,
		"code":     p.Code,
		"hostname": p.Hostname,
		"remote":   remoteIP,
	}).Info("enroll: request pending approval (pnet enroll approve <code>)")
	return &EnrollResponse{Status: StatusPending, ID: id, Code: p.Code, PollToken: pollToken}, http.StatusAccepted, nil, nil
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, PathEnrollStatus)
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	wait, _ := time.ParseDuration(r.URL.Query().Get("wait"))
	if wait > maxPollWait {
		wait = maxPollWait
	}
	deadline := time.Now().Add(wait)
	for {
		s.mu.Lock()
		s.pruneLocked(time.Now())
		p, ok := s.state.Pending[id]
		if !ok || subtle.ConstantTimeCompare([]byte(hashSecret(token)), []byte(p.PollTokenHash)) != 1 {
			s.mu.Unlock()
			writeError(w, http.StatusNotFound, "request not found or expired")
			return
		}
		if p.Status != StatusPending || !time.Now().Before(deadline) {
			resp := &EnrollResponse{Status: p.Status, ID: p.ID, Code: p.Code, Message: p.Message, Bundle: p.Bundle}
			nonce := p.Nonce
			s.mu.Unlock()
			s.writeEnroll(w, http.StatusOK, nonce, resp)
			return
		}
		ch := s.waiterLocked(id)
		s.mu.Unlock()
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-ch:
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			return
		}
		timer.Stop()
	}
}

func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	s.serveRenew(w, r, false)
}

func (s *Server) handleRenewCheck(w http.ResponseWriter, r *http.Request) {
	s.serveRenew(w, r, true)
}

func (s *Server) serveRenew(w http.ResponseWriter, r *http.Request, checkOnly bool) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req RenewRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.ServerPeerName != s.opts.ServerPeerName {
		writeError(w, http.StatusUnauthorized, "server peername mismatch")
		return
	}
	certs, err := pki.ParseCertificates([]byte(req.CertPEM))
	if err != nil || len(certs) == 0 {
		writeError(w, http.StatusBadRequest, "invalid certificate")
		return
	}
	if err := verifyRenewRequest(req, certs[0], s.now()); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	identity, revoked, err := s.verifyClientCertChain(certs)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	csr, err := pki.ParseCSRPEM([]byte(req.CSRPEM))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	csrPeerID, err := pki.PeerIDFromPublicKey(csr.PublicKey)
	if err != nil || csrPeerID != identity.PeerID {
		writeError(w, http.StatusBadRequest, "csr key must match the current certificate key")
		return
	}

	oldCN := certs[0].Subject.CommonName
	serial := certs[0].SerialNumber.String()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.reconcileIndependentRevocationsLocked()
	record := s.findRenewRecordLocked(oldCN, serial, identity.PeerID)
	if record == nil || record.Status != NodeActive {
		writeError(w, http.StatusForbidden, "certificate was not issued by this enroll server or the node is revoked")
		return
	}
	isActive := record.hasSerial(serial)
	isSuperseded := record.hasSupersededSerial(serial)
	if !isActive && !isSuperseded {
		writeError(w, http.StatusForbidden, "certificate was not issued by this enroll server or the node is revoked")
		return
	}
	if revoked && (!isSuperseded || s.isSerialRevokedOutsideSupersedeLocked(serial)) {
		writeError(w, http.StatusUnauthorized, "client certificate revoked")
		return
	}
	if checkOnly {
		now := time.Now()
		needsRenew := isSuperseded ||
			oldCN != record.PeerName ||
			!equalStringSlices(identity.Groups, record.Groups) ||
			!now.Before(certRenewAt(certs[0]))
		if !needsRenew {
			s.writeSigned(w, http.StatusOK, purposeRenew, req.Timestamp, RenewResponse{UpToDate: true})
			return
		}
	}
	if record.PeerName != oldCN && (!record.hasRenameSupersededSerial(serial) || s.isSerialRevokedOutsideSupersedeLocked(serial)) {
		writeError(w, http.StatusForbidden, "peername rename is not authorized for this certificate")
		return
	}
	var renameFromPeerName, renameFromSerial string
	if record.PeerName != oldCN && record.hasRenameSupersededSerial(serial) {
		renameFromPeerName = oldCN
		renameFromSerial = serial
	}
	previous := s.state.clone()
	bundle, err := s.issueLocked(csr, record.PeerName, record.PeerID, record.Groups, record.Hostname, record.OS, false, renameFromPeerName, renameFromSerial)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.saveLocked(); err != nil {
		s.state = previous
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.WithFields(log.Fields{"peername": record.PeerName, "not_after": bundle.NotAfter}).Info("enroll: certificate renewed")
	s.writeSigned(w, http.StatusOK, purposeRenew, req.Timestamp, RenewResponse{Bundle: bundle})
}

func (s *Server) verifyClientCertChain(certs []*x509.Certificate) (pki.Identity, bool, error) {
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	for _, cert := range s.issuerChain {
		intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         s.roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return pki.Identity{}, false, fmt.Errorf("client certificate not trusted: %w", err)
	}
	revoked := s.opts.Revocations != nil && s.opts.Revocations.IsRevoked(certs[0])
	identity := pki.ExtractIdentity(certs[0])
	if len(identity.Roles) > 0 {
		return pki.Identity{}, false, fmt.Errorf("certificates with roles must be renewed offline")
	}
	peerID, err := pki.PeerIDFromPublicKey(certs[0].PublicKey)
	if err != nil {
		return pki.Identity{}, false, err
	}
	if identity.PeerID != "" && identity.PeerID != peerID {
		return pki.Identity{}, false, fmt.Errorf("client certificate peerid mismatch")
	}
	identity.PeerID = peerID
	return identity, revoked, nil
}

// externalNameConflictLocked reports a peername held by a mesh member that is
// not in the state file. Members enrolled here are handled by the callers.
func (s *Server) externalNameConflictLocked(peerName, peerID string) bool {
	return s.state.Nodes[peerName] == nil && s.opts.PeerNameInUse != nil && s.opts.PeerNameInUse(peerName, peerID)
}

func (n *NodeRecord) hasSerial(serial string) bool {
	for _, c := range n.Certs {
		if c.Serial == serial {
			return true
		}
	}
	return false
}

func (n *NodeRecord) hasSupersededSerial(serial string) bool {
	for _, c := range n.SupersededCerts {
		if c.Serial == serial {
			return true
		}
	}
	return false
}

// ─── issuance and revocation (callers hold s.mu) ─────────────────────────────

func (s *Server) issueLocked(csr *x509.CertificateRequest, peerName, peerID string, groups []string, hostname, osName string, withConfig bool, renameFromPeerName, renameFromSerial string) (*Bundle, error) {
	// Nodes only talk to peers sharing a group, so a group-less certificate
	// would be useless.
	if len(groups) == 0 {
		return nil, fmt.Errorf("no groups for %q: pass --group or set enroll_server.default_groups", peerName)
	}
	// Render the config before touching state so a failure leaves no
	// half-issued node record behind.
	var clientConfig []byte
	if withConfig && s.opts.ClientConfig != nil {
		var err error
		if clientConfig, err = s.opts.ClientConfig(peerName, groups); err != nil {
			return nil, fmt.Errorf("render client config: %w", err)
		}
	}
	leafReq := pki.LeafRequest{
		PeerName:  peerName,
		PeerID:    peerID,
		Groups:    groups,
		Validity:  s.opts.CertValidity,
		NotBefore: s.now(),
	}
	if s.opts.IssueSerial != nil {
		if serial := s.opts.IssueSerial(); serial != nil {
			leafReq.Serial = serial
		}
	}
	cert, err := pki.IssueLeafFromCSR(s.issuer, s.issuerKey, csr, leafReq)
	if err != nil {
		return nil, err
	}
	now := s.now()
	record := s.state.Nodes[peerName]
	if record == nil || record.PeerID != peerID {
		record = &NodeRecord{PeerName: peerName, PeerID: peerID, CreatedAt: now}
		s.state.Nodes[peerName] = record
	}
	record.Groups = append([]string(nil), groups...)
	record.Status = NodeActive
	record.RevokedAt = nil
	if hostname != "" {
		record.Hostname = hostname
	}
	if osName != "" {
		record.OS = osName
	}
	record.UpdatedAt = now
	record.SupersededCerts = pruneCerts(record.SupersededCerts, now)
	record.Certs = append(pruneCerts(record.Certs, now), IssuedCert{
		Serial:   cert.SerialNumber.String(),
		IssuedAt: now,
		NotAfter: cert.NotAfter,
	})

	bundle := &Bundle{
		PeerName:       peerName,
		PeerID:         peerID,
		Groups:         append([]string(nil), groups...),
		NotAfter:       cert.NotAfter,
		CertPEM:        string(pki.EncodeCertsPEM(append([]*x509.Certificate{cert}, s.issuerChain...)...)),
		CAFiles:        append([]string(nil), s.caFilesPEM...),
		ServerPeerName: s.opts.ServerPeerName,
	}
	if len(s.currentCRL) > 0 {
		bundle.CRLs = []CRLBlob{{
			CRLPEM:         string(pki.EncodeCRLPEM(s.currentCRL)),
			IssuerChainPEM: string(pki.EncodeCertsPEM(s.crlIssuerChain()...)),
		}}
	}
	bundle.ConfigYAML = string(clientConfig)
	if renameFromPeerName != "" {
		bundle.RenameFromPeerName = renameFromPeerName
		bundle.RenameFromSerial = renameFromSerial
	}
	payload, err := bundlePayload(bundle)
	if err != nil {
		return nil, err
	}
	bundle.Signature, err = signBytes(s.issuerKey.(ed25519.PrivateKey), payload)
	if err != nil {
		return nil, err
	}
	return bundle, nil
}

func pruneCerts(certs []IssuedCert, now time.Time) []IssuedCert {
	out := certs[:0]
	for _, c := range certs {
		if c.NotAfter.After(now) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// crlIssuerChain is the chain receivers need to verify our CRLs (issuer first).
func (s *Server) crlIssuerChain() []*x509.Certificate {
	if isSelfSigned(s.issuer) {
		return []*x509.Certificate{s.issuer}
	}
	return s.issuerChain
}

func (s *Server) appendRevokedUniqueLocked(entry RevokedEntry) {
	for _, existing := range s.state.Revoked {
		if existing.Serial == entry.Serial {
			return
		}
	}
	s.state.Revoked = append(s.state.Revoked, entry)
}

func (s *Server) markSerialIndependentlyRevokedLocked(serial string) {
	for i := range s.state.Revoked {
		if s.state.Revoked[i].Serial == serial {
			s.state.Revoked[i].Independent = true
			return
		}
	}
}

// reconcileIndependentRevocationsLocked marks supersede-audit revocations as
// Independent when a held CRL newer than our published CRL lists the serial.
// ReconcileRevocationsFromHeldCRL marks supersede-audit revocations as independent
// when the shared CRL set has a newer CRL than our published CRL, then persists state.
func (s *Server) ReconcileRevocationsFromHeldCRL() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reconcileIndependentRevocationsLocked()
	return s.saveLocked()
}

// publishedCRLNumberLocked returns the CRL list number of our last locally published CRL.
func (s *Server) publishedCRLNumberLocked() *big.Int {
	if len(s.currentCRL) > 0 {
		if n := crlListNumber(s.currentCRL); n != nil {
			return n
		}
	}
	if s.state.CRLNumber > 0 {
		return big.NewInt(s.state.CRLNumber)
	}
	return big.NewInt(0)
}

func (s *Server) reconcileIndependentRevocationsLocked() {
	if s.opts.Revocations == nil {
		return
	}
	localNum := s.publishedCRLNumberLocked()
	held, ok := s.opts.Revocations.Get(pki.CRLIssuerKey(s.issuer.RawSubject))
	if !ok || held.Number.Cmp(localNum) <= 0 {
		return
	}
	for i := range s.state.Revoked {
		r := &s.state.Revoked[i]
		if r.Independent {
			continue
		}
		switch r.Reason {
		case "group-change", crlReasonPeerNameRename:
			if s.opts.Revocations.IsSerialRevoked(r.Serial) {
				r.Independent = true
			}
		}
	}
}

func (s *Server) isSerialRevokedOutsideSupersedeLocked(serial string) bool {
	supersedeAudit := false
	for _, r := range s.state.Revoked {
		if r.Serial != serial {
			continue
		}
		if r.Independent {
			return true
		}
		switch r.Reason {
		case "group-change", crlReasonPeerNameRename:
			supersedeAudit = true
		default:
			return true
		}
	}
	if s.opts.Revocations == nil || !s.opts.Revocations.IsSerialRevoked(serial) {
		return false
	}
	if !supersedeAudit {
		return true
	}
	held, ok := s.opts.Revocations.Get(pki.CRLIssuerKey(s.issuer.RawSubject))
	if !ok {
		return false
	}
	localNum := s.publishedCRLNumberLocked()
	if held.Number.Cmp(localNum) > 0 {
		s.markSerialIndependentlyRevokedLocked(serial)
		return true
	}
	return false
}

func crlListNumber(der []byte) *big.Int {
	if len(der) == 0 {
		return nil
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil
	}
	if crl.Number == nil {
		return big.NewInt(0)
	}
	return new(big.Int).Set(crl.Number)
}

func (s *Server) revokeCertsLocked(record *NodeRecord, now time.Time) {
	for i := range s.state.Revoked {
		if s.state.Revoked[i].PeerName == record.PeerName {
			s.state.Revoked[i].Reason = ""
		}
	}
	for _, c := range pruneCerts(record.Certs, now) {
		s.appendRevokedUniqueLocked(RevokedEntry{
			Serial:    c.Serial,
			PeerName:  record.PeerName,
			RevokedAt: now,
			NotAfter:  c.NotAfter,
		})
	}
	record.Certs = nil
	record.SupersededCerts = nil
}

func (s *Server) supersedeCertsLocked(record *NodeRecord, now time.Time) int {
	record.SupersededCerts = pruneCerts(record.SupersededCerts, now)
	active := pruneCerts(record.Certs, now)
	for _, c := range active {
		s.appendRevokedUniqueLocked(RevokedEntry{
			Serial:    c.Serial,
			PeerName:  record.PeerName,
			RevokedAt: now,
			NotAfter:  c.NotAfter,
			Reason:    "group-change",
		})
		if !record.hasSupersededSerial(c.Serial) {
			record.SupersededCerts = append(record.SupersededCerts, c)
		}
	}
	record.Certs = nil
	return len(active)
}

// regenerateCRLLocked signs a fresh CRL; the caller must publish it via
// publishCRL after releasing the lock.
func (s *Server) regenerateCRLLocked(now time.Time) ([]byte, error) {
	s.reconcileIndependentRevocationsLocked()
	kept := s.state.Revoked[:0]
	entries := make([]pki.RevokedSerial, 0, len(s.state.Revoked))
	for _, r := range s.state.Revoked {
		if r.NotAfter.After(now) {
			kept = append(kept, r)
			entries = append(entries, pki.RevokedSerial{Serial: r.Serial, RevokedAt: r.RevokedAt})
		}
	}
	s.state.Revoked = kept
	number := now.UnixNano()
	if number <= s.state.CRLNumber {
		number = s.state.CRLNumber + 1
	}
	der, err := pki.CreateCRLDER(s.issuer, s.issuerKey, entries, big.NewInt(number), now, now.Add(crlValidity))
	if err != nil {
		return nil, err
	}
	s.state.CRLNumber = number
	s.currentCRL = der
	return der, nil
}

func (s *Server) publishCRL(der []byte) {
	if len(der) == 0 || s.opts.OnCRL == nil {
		return
	}
	s.opts.OnCRL(der, s.crlIssuerChain())
}

func (s *Server) publishInitialCRL() {
	s.mu.Lock()
	if s.state.CRLNumber == 0 && len(s.state.Revoked) == 0 {
		s.mu.Unlock()
		return
	}
	previous, previousCRL := s.state.clone(), s.currentCRL
	der, err := s.regenerateCRLLocked(time.Now())
	if err == nil {
		err = s.saveLocked()
	}
	if err != nil {
		s.state, s.currentCRL = previous, previousCRL
	}
	s.mu.Unlock()
	if err != nil {
		log.WithError(err).Warn("enroll: generate initial CRL failed")
		return
	}
	s.publishCRL(der)
}

func (s *Server) maintenanceLoop(ctx context.Context) {
	ticker := time.NewTicker(maintenanceTick)
	defer ticker.Stop()
	lastCRL := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.mu.Lock()
			previous, previousCRL := s.state.clone(), s.currentCRL
			changed := s.pruneLocked(now)
			var der []byte
			var err error
			if now.Sub(lastCRL) >= crlRefreshInterval && s.state.CRLNumber > 0 {
				der, err = s.regenerateCRLLocked(now)
				changed = changed || err == nil
			}
			if changed {
				if saveErr := s.saveLocked(); saveErr != nil {
					err = saveErr
				}
			}
			if err != nil {
				s.state, s.currentCRL = previous, previousCRL
				der = nil
			} else if len(der) > 0 {
				lastCRL = now
			}
			s.mu.Unlock()
			if err != nil {
				log.WithError(err).Warn("enroll: refresh CRL failed")
			}
			s.publishCRL(der)
		}
	}
}

// pruneLocked drops expired pending requests and auth keys.
func (s *Server) pruneLocked(now time.Time) bool {
	changed := false
	for id, p := range s.state.Pending {
		if !now.Before(p.ExpiresAt) {
			delete(s.state.Pending, id)
			s.notifyLocked(id)
			changed = true
		}
	}
	for id, k := range s.state.AuthKeys {
		if now.After(k.ExpiresAt) {
			delete(s.state.AuthKeys, id)
			changed = true
		}
	}
	for _, n := range s.state.Nodes {
		prevCerts := len(n.Certs)
		n.Certs = pruneCerts(n.Certs, now)
		if len(n.Certs) != prevCerts {
			changed = true
		}
		prevSuperseded := len(n.SupersededCerts)
		n.SupersededCerts = pruneCerts(n.SupersededCerts, now)
		if len(n.SupersededCerts) != prevSuperseded {
			changed = true
		}
	}
	return changed
}

func (s *Server) saveLocked() error {
	return saveState(s.opts.StateFile, s.state)
}

func (s *Server) waiterLocked(id string) chan struct{} {
	ch, ok := s.waiters[id]
	if !ok {
		ch = make(chan struct{})
		s.waiters[id] = ch
	}
	return ch
}

func (s *Server) notifyLocked(id string) {
	if ch, ok := s.waiters[id]; ok {
		close(ch)
		delete(s.waiters, id)
	}
}

func (s *Server) findAuthKeyLocked(plain string) *AuthKey {
	hash := hashSecret(strings.TrimSpace(plain))
	for _, k := range s.state.AuthKeys {
		if subtle.ConstantTimeCompare([]byte(k.Hash), []byte(hash)) == 1 {
			return k
		}
	}
	return nil
}

func (s *Server) findPendingLocked(ref string) *PendingRequest {
	ref = strings.TrimSpace(ref)
	if p, ok := s.state.Pending[ref]; ok {
		return p
	}
	code := normalizeCode(ref)
	for _, p := range s.state.Pending {
		if p.Status == StatusPending && normalizeCode(p.Code) == code {
			return p
		}
	}
	return nil
}

// ─── admin operations ────────────────────────────────────────────────────────

// PendingView is a pending request without secrets.
type PendingView struct {
	ID        string    `json:"id"`
	Code      string    `json:"code"`
	PeerName  string    `json:"peername"`
	PeerID    string    `json:"peerid"`
	Hostname  string    `json:"hostname,omitempty"`
	OS        string    `json:"os,omitempty"`
	Remote    string    `json:"remote,omitempty"`
	Conflict  string    `json:"conflict,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) Pending() []PendingView {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(time.Now())
	out := make([]PendingView, 0, len(s.state.Pending))
	for _, p := range s.state.Pending {
		if p.Status != StatusPending {
			continue
		}
		view := PendingView{
			ID: p.ID, Code: p.Code, PeerName: p.PeerName, PeerID: p.PeerID,
			Hostname: p.Hostname, OS: p.OS, Remote: p.RemoteAddr,
			CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt,
		}
		if existing := s.state.Nodes[p.PeerName]; existing != nil && existing.PeerID != p.PeerID {
			view.Conflict = fmt.Sprintf("peername in use (%s)", existing.Status)
		} else if s.externalNameConflictLocked(p.PeerName, p.PeerID) {
			view.Conflict = "peername in use (mesh member not enrolled here)"
		}
		out = append(out, view)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// Approve issues a certificate for a pending request referenced by ID or
// verification code. force replaces an existing node with the same peername
// (its certificates are revoked).
func (s *Server) Approve(ref string, groups []string, force bool) (*NodeRecord, error) {
	s.mu.Lock()
	s.pruneLocked(time.Now())
	previous := s.state.clone()
	previousCRL := s.currentCRL
	record, crl, err := s.approveLocked(ref, groups, force)
	if err != nil {
		s.state = previous
		s.currentCRL = previousCRL
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	s.publishCRL(crl)
	log.WithFields(log.Fields{"peername": record.PeerName, "groups": record.Groups}).Info("enroll: request approved")
	if s.opts.OnApproved != nil {
		s.opts.OnApproved(*record)
	}
	return record, nil
}

func (s *Server) approveLocked(ref string, groups []string, force bool) (*NodeRecord, []byte, error) {
	now := time.Now()
	p := s.findPendingLocked(ref)
	if p == nil || p.Status != StatusPending {
		return nil, nil, fmt.Errorf("%w: pending request %q", ErrNotFound, ref)
	}
	var crl []byte
	if existing := s.state.Nodes[p.PeerName]; existing != nil && existing.PeerID != p.PeerID {
		if !force {
			return nil, nil, fmt.Errorf("%w: peername %q is already enrolled (%s) with another key; use --force to replace it and revoke its certificates", ErrConflict, p.PeerName, existing.Status)
		}
		s.revokeCertsLocked(existing, now)
		delete(s.state.Nodes, p.PeerName)
		var err error
		if crl, err = s.regenerateCRLLocked(now); err != nil {
			return nil, nil, err
		}
	} else if existing == nil && !force && s.externalNameConflictLocked(p.PeerName, p.PeerID) {
		return nil, nil, fmt.Errorf("%w: peername %q is used by a mesh member not enrolled by this server; use --force to take it over (revoke its old certificate offline)", ErrConflict, p.PeerName)
	}
	if len(groups) == 0 {
		groups = s.opts.DefaultGroups
	}
	csr, err := pki.ParseCSRPEM([]byte(p.CSRPEM))
	if err != nil {
		return nil, nil, err
	}
	bundle, err := s.issueLocked(csr, p.PeerName, p.PeerID, groups, p.Hostname, p.OS, true, "", "")
	if err != nil {
		return nil, nil, err
	}
	p.Status = StatusApproved
	p.Bundle = bundle
	p.CSRPEM = ""
	record := *s.state.Nodes[p.PeerName]
	err = s.saveLocked()
	if err != nil {
		return nil, nil, err
	}
	s.notifyLocked(p.ID)
	return &record, crl, nil
}

func (s *Server) Reject(ref, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(time.Now())
	p := s.findPendingLocked(ref)
	if p == nil || p.Status != StatusPending {
		return fmt.Errorf("%w: pending request %q", ErrNotFound, ref)
	}
	previous := *p
	p.Status = StatusRejected
	p.Message = reason
	p.CSRPEM = ""
	if err := s.saveLocked(); err != nil {
		*p = previous
		return err
	}
	s.notifyLocked(p.ID)
	log.WithFields(log.Fields{"peername": p.PeerName, "code": p.Code}).Info("enroll: request rejected")
	return nil
}

// Revoke revokes every unexpired certificate of peerName and publishes a CRL.
func (s *Server) Revoke(peerName string) (*NodeRecord, error) {
	now := time.Now()
	s.mu.Lock()
	record := s.state.Nodes[peerName]
	if record == nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: node %q", ErrNotFound, peerName)
	}
	previous := s.state.clone()
	previousCRL := s.currentCRL
	s.revokeCertsLocked(record, now)
	record.Status = NodeRevoked
	record.RevokedAt = &now
	record.UpdatedAt = now
	crl, err := s.regenerateCRLLocked(now)
	if err == nil {
		err = s.saveLocked()
	}
	if err != nil {
		s.state = previous
		s.currentCRL = previousCRL
	}
	out := cloneNodeRecord(record)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	s.publishCRL(crl)
	log.WithField("peername", peerName).Info("enroll: node revoked")
	return &out, nil
}

// UpdateGroups changes an active enrolled node's groups, revoking its current
// unexpired certificate(s) in the CRL while keeping them eligible for
// authenticated renewal to pick up the new groups.
func (s *Server) UpdateGroups(peerName string, groups []string) (*NodeRecord, error) {
	peerName = strings.TrimSpace(peerName)
	if peerName == "" {
		return nil, fmt.Errorf("%w: peername is required", ErrInvalid)
	}
	cleanGroups, err := normalizeGroups(groups)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	s.mu.Lock()
	record := s.state.Nodes[peerName]
	if record == nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: node %q", ErrNotFound, peerName)
	}
	if record.Status != NodeActive {
		status := record.Status
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: node %q is %s", ErrConflict, peerName, status)
	}
	if equalStringSlices(record.Groups, cleanGroups) {
		out := cloneNodeRecord(record)
		s.mu.Unlock()
		return &out, nil
	}
	for _, c := range record.Certs {
		if !c.NotAfter.After(now) {
			continue
		}
		if s.isSerialRevokedOutsideSupersedeLocked(c.Serial) {
			s.mu.Unlock()
			return nil, fmt.Errorf("%w: certificate %s for %q is already revoked", ErrConflict, c.Serial, peerName)
		}
	}
	previous := s.state.clone()
	previousCRL := s.currentCRL
	revokedCount := s.supersedeCertsLocked(record, now)
	record.Groups = append([]string(nil), cleanGroups...)
	record.UpdatedAt = now
	var crl []byte
	if revokedCount > 0 {
		crl, err = s.regenerateCRLLocked(now)
	}
	if err == nil {
		err = s.saveLocked()
	}
	if err != nil {
		s.state = previous
		s.currentCRL = previousCRL
		s.mu.Unlock()
		return nil, err
	}
	out := cloneNodeRecord(record)
	s.mu.Unlock()
	if len(crl) > 0 {
		s.publishCRL(crl)
	}
	log.WithFields(log.Fields{
		"peername":      peerName,
		"groups":        cleanGroups,
		"revoked_certs": revokedCount,
	}).Info("enroll: node groups updated")
	return &out, nil
}

func (s *Server) Nodes() []NodeRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]NodeRecord, 0, len(s.state.Nodes))
	for _, n := range s.state.Nodes {
		out = append(out, cloneNodeRecord(n))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerName < out[j].PeerName })
	return out
}

// Revocations returns a copy of the tracked revoked certificates and the
// current CRL number.
func (s *Server) Revocations() ([]RevokedEntry, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]RevokedEntry(nil), s.state.Revoked...)
	return out, s.state.CRLNumber
}

// CreateAuthKey returns the plaintext key once; only its hash is stored.
func (s *Server) CreateAuthKey(groups []string, reusable bool, ttl time.Duration, description string) (string, AuthKey, error) {
	if ttl <= 0 {
		return "", AuthKey{}, fmt.Errorf("auth key ttl must be positive")
	}
	secret, err := randomHex(24)
	if err != nil {
		return "", AuthKey{}, err
	}
	id, err := randomHex(4)
	if err != nil {
		return "", AuthKey{}, err
	}
	plain := "pnetkey-" + secret
	now := time.Now()
	key := &AuthKey{
		ID:          id,
		Hash:        hashSecret(plain),
		Groups:      append([]string(nil), groups...),
		Reusable:    reusable,
		Description: truncate(description, 200),
		CreatedAt:   now,
		ExpiresAt:   now.Add(ttl),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.AuthKeys[id] = key
	if err := s.saveLocked(); err != nil {
		delete(s.state.AuthKeys, id)
		return "", AuthKey{}, err
	}
	return plain, *key, nil
}

func (s *Server) AuthKeys() []AuthKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(time.Now())
	out := make([]AuthKey, 0, len(s.state.AuthKeys))
	for _, k := range s.state.AuthKeys {
		view := *k
		view.Hash = ""
		out = append(out, view)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Server) DeleteAuthKey(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.state.AuthKeys[id]
	if !ok {
		return fmt.Errorf("%w: auth key %q", ErrNotFound, id)
	}
	delete(s.state.AuthKeys, id)
	if err := s.saveLocked(); err != nil {
		s.state.AuthKeys[id] = key
		return err
	}
	return nil
}

// ─── helpers ─────────────────────────────────────────────────────────────────

type ipLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	seen   map[string]*ipWindow
}

type ipWindow struct {
	start time.Time
	count int
}

func newIPLimiter(limit int, window time.Duration) *ipLimiter {
	return &ipLimiter{limit: limit, window: window, seen: make(map[string]*ipWindow)}
}

func (l *ipLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.seen) > 10000 {
		l.seen = make(map[string]*ipWindow)
	}
	w := l.seen[ip]
	if w == nil || now.Sub(w.start) >= l.window {
		l.seen[ip] = &ipWindow{start: now, count: 1}
		return true
	}
	if w.count >= l.limit {
		return false
	}
	w.count++
	return true
}

func decodeBody(w http.ResponseWriter, r *http.Request, out any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("decode request: %w", err)
	}
	return nil
}

type errorResponse struct {
	Error string `json:"error"`
}

func (s *Server) writeEnroll(w http.ResponseWriter, status int, nonce int64, resp *EnrollResponse) {
	resp.ServerPeerName = s.opts.ServerPeerName
	s.writeSigned(w, status, purposeEnroll, nonce, resp)
}

func (s *Server) writeSigned(w http.ResponseWriter, status int, purpose string, nonce int64, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encode response")
		return
	}
	sig, err := signBytes(s.issuerKey.(ed25519.PrivateKey), responsePayload(purpose, nonce, body))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "sign response")
		return
	}
	writeJSON(w, status, signedResponse{
		Purpose: purpose, Nonce: nonce, Body: body,
		SignerCertPEM: s.signerCertPEM, Signature: sig,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}

func remoteHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("generate random: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func normalizeGroups(groups []string) ([]string, error) {
	if len(groups) == 0 {
		return nil, fmt.Errorf("%w: at least one group is required", ErrInvalid)
	}
	out := make([]string, 0, len(groups))
	seen := make(map[string]struct{}, len(groups))
	for _, raw := range groups {
		g := strings.TrimSpace(raw)
		if g == "" || strings.IndexFunc(g, unicode.IsSpace) != -1 || strings.ContainsAny(g, `:/\`) || strings.Contains(g, "..") {
			return nil, fmt.Errorf("%w: invalid group name %q", ErrInvalid, raw)
		}
		key := strings.ToLower(g)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, g)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one group is required", ErrInvalid)
	}
	return out, nil
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func certRenewAt(leaf *x509.Certificate) time.Time {
	return leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 2 / 3)
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}
