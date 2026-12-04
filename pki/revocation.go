package pki

// revocation.go keeps verified CRLs in memory so revocations learned at
// runtime (member-sync gossip, enroll server) take effect on the next
// handshake without touching config files.

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"sort"
	"sync"
	"time"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
)

// CRLEntry is one verified CRL plus the chain of its issuer (issuer first).
type CRLEntry struct {
	IssuerKey   string
	Number      *big.Int
	ThisUpdate  time.Time
	DER         []byte
	IssuerChain [][]byte

	revoked map[string]struct{}
}

// CRLSet holds the newest verified CRL per issuer. All methods are nil-safe so
// callers that do not track runtime revocations can pass a nil set.
type CRLSet struct {
	mu       sync.RWMutex
	byIssuer map[string]*CRLEntry
}

func NewCRLSet() *CRLSet {
	return &CRLSet{byIssuer: make(map[string]*CRLEntry)}
}

// CRLIssuerKey identifies an issuer by the hash of its raw subject so CRLs and
// certificates can be matched without trusting textual names.
func CRLIssuerKey(rawSubject []byte) string {
	sum := sha256.Sum256(rawSubject)
	return hex.EncodeToString(sum[:])
}

// Add verifies crlDER against issuerChain (issuer first) anchored at roots and
// stores it when it is newer than the CRL already held for that issuer.
func (s *CRLSet) Add(crlDER []byte, issuerChain []*x509.Certificate, roots *x509.CertPool) (bool, error) {
	if s == nil {
		return false, nil
	}
	if len(issuerChain) == 0 {
		return false, fmt.Errorf("crl issuer chain is empty")
	}
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		return false, fmt.Errorf("parse crl: %w", err)
	}
	issuer := issuerChain[0]
	if !issuer.IsCA {
		return false, fmt.Errorf("crl issuer %q is not a CA", issuer.Subject.CommonName)
	}
	intermediates := x509.NewCertPool()
	for _, cert := range issuerChain[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := issuer.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return false, fmt.Errorf("crl issuer not trusted: %w", err)
	}
	if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
		return false, fmt.Errorf("crl issuer does not match issuer certificate")
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return false, fmt.Errorf("crl signature: %w", err)
	}
	entry := &CRLEntry{
		IssuerKey:  CRLIssuerKey(crl.RawIssuer),
		Number:     crlNumber(crl),
		ThisUpdate: crl.ThisUpdate,
		DER:        append([]byte(nil), crlDER...),
		revoked:    make(map[string]struct{}, len(crl.RevokedCertificateEntries)),
	}
	for _, cert := range issuerChain {
		entry.IssuerChain = append(entry.IssuerChain, append([]byte(nil), cert.Raw...))
	}
	for _, revoked := range crl.RevokedCertificateEntries {
		entry.revoked[revoked.SerialNumber.String()] = struct{}{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byIssuer == nil {
		s.byIssuer = make(map[string]*CRLEntry)
	}
	if existing, ok := s.byIssuer[entry.IssuerKey]; ok && !entry.newerThan(existing) {
		return false, nil
	}
	s.byIssuer[entry.IssuerKey] = entry
	return true, nil
}

func (e *CRLEntry) newerThan(other *CRLEntry) bool {
	return e.Number.Cmp(other.Number) > 0
}

func crlNumber(crl *x509.RevocationList) *big.Int {
	if crl.Number == nil {
		return big.NewInt(0)
	}
	return new(big.Int).Set(crl.Number)
}

// IsRevoked reports whether cert is listed by the CRL of its issuer.
func (s *CRLSet) IsRevoked(cert *x509.Certificate) bool {
	if s == nil || cert == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.byIssuer[CRLIssuerKey(cert.RawIssuer)]
	if !ok {
		return false
	}
	_, revoked := entry.revoked[cert.SerialNumber.String()]
	return revoked
}

// IsSerialRevoked reports whether any held CRL lists serial (base10). Serials
// are 128-bit random values, so issuer-agnostic matching is safe here.
func (s *CRLSet) IsSerialRevoked(serial string) bool {
	if s == nil || serial == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, entry := range s.byIssuer {
		if _, ok := entry.revoked[serial]; ok {
			return true
		}
	}
	return false
}

// Entries returns the held CRLs sorted by issuer key.
func (s *CRLSet) Entries() []CRLEntry {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	out := make([]CRLEntry, 0, len(s.byIssuer))
	for _, entry := range s.byIssuer {
		out = append(out, *entry)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].IssuerKey < out[j].IssuerKey })
	return out
}

// Get returns the CRL held for issuerKey.
func (s *CRLSet) Get(issuerKey string) (CRLEntry, bool) {
	if s == nil {
		return CRLEntry{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.byIssuer[issuerKey]
	if !ok {
		return CRLEntry{}, false
	}
	return *entry, true
}

// ParseCertificateDERs parses a list of DER certificates.
func ParseCertificateDERs(ders [][]byte) ([]*x509.Certificate, error) {
	out := make([]*x509.Certificate, 0, len(ders))
	for _, der := range ders {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
	return out, nil
}

// LoadCertPool loads every certificate in files into a pool.
func LoadCertPool(files []string) (*x509.CertPool, []*x509.Certificate, error) {
	pool := x509.NewCertPool()
	var all []*x509.Certificate
	for _, path := range files {
		certs, err := LoadCertificateFile(path)
		if err != nil {
			return nil, nil, err
		}
		for _, cert := range certs {
			pool.AddCert(cert)
			all = append(all, cert)
		}
	}
	return pool, all, nil
}

// ReadCRLFile returns the DER bytes of a PEM or DER encoded CRL file.
func ReadCRLFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(data); block != nil {
		return block.Bytes, nil
	}
	return data, nil
}

// FindIssuer returns the certificate in candidates whose subject issued crlDER.
func FindIssuer(crlDER []byte, candidates []*x509.Certificate) (*x509.Certificate, error) {
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		return nil, fmt.Errorf("parse crl: %w", err)
	}
	for _, cert := range candidates {
		if cert.IsCA && bytes.Equal(cert.RawSubject, crl.RawIssuer) {
			return cert, nil
		}
	}
	return nil, fmt.Errorf("crl issuer not found among CA certificates")
}

// RevokedSerial is one entry for CreateCRLDER.
type RevokedSerial struct {
	Serial    string
	RevokedAt time.Time
}

// CreateCRLDER signs a v2 CRL with an explicit CRL number so that consumers
// can order successive CRLs from the same issuer.
func CreateCRLDER(issuer *x509.Certificate, issuerKey crypto.PrivateKey, revoked []RevokedSerial, number *big.Int, thisUpdate, nextUpdate time.Time) ([]byte, error) {
	signer, ok := issuerKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("issuer key %T cannot sign", issuerKey)
	}
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, item := range revoked {
		serial, ok := new(big.Int).SetString(item.Serial, 10)
		if !ok {
			return nil, fmt.Errorf("invalid revoked serial %q", item.Serial)
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: item.RevokedAt.UTC()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		RevokedCertificateEntries: entries,
		Number:                    number,
		ThisUpdate:                thisUpdate.UTC(),
		NextUpdate:                nextUpdate.UTC(),
	}, issuer, signer)
	if err != nil {
		return nil, fmt.Errorf("create crl: %w", err)
	}
	return der, nil
}

// LeafRequest describes the identity an issuer decides to grant. Roles are
// intentionally absent: online issuance never grants administrative roles.
type LeafRequest struct {
	PeerName string
	PeerID   string
	Groups   []string
	Validity time.Duration
	// Serial, when set, fixes the leaf serial (tests only).
	Serial *big.Int
	// NotBefore, when set, fixes leaf validity start (tests only).
	NotBefore time.Time
}

// IssueLeafFromCSR verifies the CSR self-signature (proof of key possession)
// and issues a leaf certificate for its public key. The CSR subject and
// extensions are ignored; identity comes only from req.
func IssueLeafFromCSR(issuer *x509.Certificate, issuerKey crypto.PrivateKey, csr *x509.CertificateRequest, req LeafRequest) (*x509.Certificate, error) {
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("check csr signature: %w", err)
	}
	peerID, err := PeerIDFromPublicKey(csr.PublicKey)
	if err != nil {
		return nil, err
	}
	if req.PeerID != "" && req.PeerID != peerID {
		return nil, fmt.Errorf("csr public key peerid %s != expected %s", peerID, req.PeerID)
	}
	var serial *big.Int
	if req.Serial != nil {
		serial = new(big.Int).Set(req.Serial)
	} else {
		var err error
		serial, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return nil, fmt.Errorf("generate serial: %w", err)
		}
	}
	now := time.Now().UTC()
	if !req.NotBefore.IsZero() {
		now = req.NotBefore.UTC()
	}
	notAfter := now.Add(req.Validity)
	if notAfter.After(issuer.NotAfter) {
		notAfter = issuer.NotAfter
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   req.PeerName,
			Organization: append([]string(nil), req.Groups...),
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{
			{Id: OIDPeerName, Value: []byte(req.PeerName)},
			{Id: OIDPeerID, Value: []byte(peerID)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, issuer, csr.PublicKey, issuerKey)
	if err != nil {
		return nil, fmt.Errorf("sign certificate: %w", err)
	}
	return x509.ParseCertificate(der)
}

// ParseCSRPEM decodes a PEM certificate request.
func ParseCSRPEM(data []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("invalid csr PEM")
	}
	return x509.ParseCertificateRequest(block.Bytes)
}

// PeerIDFromPublicKey derives the libp2p peer ID string for a certificate key.
func PeerIDFromPublicKey(pub crypto.PublicKey) (string, error) {
	libp2pPub, err := Libp2pPublicKey(pub)
	if err != nil {
		return "", err
	}
	id, err := libp2ppeer.IDFromPublicKey(libp2pPub)
	if err != nil {
		return "", fmt.Errorf("derive peerid: %w", err)
	}
	return id.String(), nil
}

// EncodeCertsPEM concatenates certificates as PEM.
func EncodeCertsPEM(certs ...*x509.Certificate) []byte {
	var buf bytes.Buffer
	for _, cert := range certs {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return buf.Bytes()
}

// EncodeCRLPEM wraps CRL DER bytes in PEM.
func EncodeCRLPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

// EncodeCRLBundle stores a CRL followed by its issuer chain as PEM; this is
// the on-disk format of the CRL cache.
func EncodeCRLBundle(crlDER []byte, issuerChain [][]byte) []byte {
	buf := EncodeCRLPEM(crlDER)
	for _, der := range issuerChain {
		buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return buf
}

// DecodeCRLBundle parses EncodeCRLBundle output.
func DecodeCRLBundle(data []byte) ([]byte, []*x509.Certificate, error) {
	var crlDER []byte
	var chain []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		switch block.Type {
		case "X509 CRL":
			crlDER = block.Bytes
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, nil, fmt.Errorf("parse crl issuer certificate: %w", err)
			}
			chain = append(chain, cert)
		}
	}
	if crlDER == nil {
		return nil, nil, fmt.Errorf("no CRL block found")
	}
	return crlDER, chain, nil
}

// CRLCacheFileName returns the cache file name for a CRL, keyed by issuer so
// newer CRLs replace older ones.
func CRLCacheFileName(crlDER []byte) (string, error) {
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		return "", fmt.Errorf("parse crl: %w", err)
	}
	return CRLIssuerKey(crl.RawIssuer) + ".pem", nil
}
