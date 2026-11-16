package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
)

var (
	OIDPeerName = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 59685, 1, 1}
	OIDPeerID   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 59685, 1, 2}
	// OIDNodeRole carries a comma-separated list of administrative roles
	// granted to this node (e.g. "policy-admin,config-admin").
	// Only present in certificates explicitly issued with --roles.
	OIDNodeRole = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 59685, 1, 3}
)

type Identity struct {
	PeerName  string    `json:"peername"`
	Roles     []string  `json:"roles,omitempty"`
	Groups    []string  `json:"groups,omitempty"`
	PeerID    string    `json:"peerid"`
	Serial    string    `json:"serial"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	IsCA      bool      `json:"is_ca"`
}

// HasRole reports whether the identity carries the given role.
func (id Identity) HasRole(role string) bool {
	for _, r := range id.Roles {
		if r == role {
			return true
		}
	}
	return false
}

type VerifyOptions struct {
	CertFile   string
	CAFiles    []string
	CRLFiles   []string
	KeyFile    string
	RequireCA  bool
	VerifyTime time.Time
	// Revocations holds CRLs learned at runtime; checked in addition to CRLFiles.
	Revocations *CRLSet
}

type VerifyResult struct {
	Identity      Identity `json:"identity"`
	ChainVerified bool     `json:"chain_verified"`
	CRLChecked    bool     `json:"crl_checked"`
	KeyMatched    bool     `json:"key_matched"`
}

type GeneratedCA struct {
	PeerName string   `json:"peername"`
	Groups   []string `json:"groups,omitempty"`
	CertFile string   `json:"cert_file"`
	KeyFile  string   `json:"key_file"`
}

func GenerateNodeKey(outFile string) (string, error) {
	libp2pPriv, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate libp2p ed25519 private key: %w", err)
	}
	raw, err := libp2pPriv.Raw()
	if err != nil {
		return "", fmt.Errorf("extract raw libp2p private key: %w", err)
	}
	var stdKey ed25519.PrivateKey
	switch len(raw) {
	case ed25519.PrivateKeySize:
		stdKey = ed25519.PrivateKey(append([]byte(nil), raw...))
	case ed25519.SeedSize:
		stdKey = ed25519.NewKeyFromSeed(raw)
	default:
		return "", fmt.Errorf("unexpected ed25519 private key size: %d", len(raw))
	}
	peerID, err := libp2ppeer.IDFromPrivateKey(libp2pPriv)
	if err != nil {
		return "", fmt.Errorf("derive peerid from generated key: %w", err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(stdKey)
	if err != nil {
		return "", fmt.Errorf("marshal pkcs8 private key: %w", err)
	}
	if err := writePEMFile(outFile, "PRIVATE KEY", encoded, 0o600); err != nil {
		return "", err
	}
	return peerID.String(), nil
}

// caPathLenConstraint converts a user-facing maxPathLen value into the
// two x509.Certificate fields that control the BasicConstraints extension.
//
//	-1 (or any negative)  → no pathLenConstraint written (unlimited depth)
//	 0                    → pathlen:0 (this CA may only sign leaf certs)
//	 N (N > 0)            → pathlen:N (at most N more CA levels below this one)
func caPathLenConstraint(maxPathLen int) (pathLen int, pathLenZero bool) {
	if maxPathLen < 0 {
		return 0, false // MaxPathLen=0, MaxPathLenZero=false → constraint absent
	}
	if maxPathLen == 0 {
		return 0, true // pathlen:0 → only leaf certs
	}
	return maxPathLen, false
}

// GenerateCA creates a self-signed CA certificate and private key.
// The CA cert carries the peername in Subject CN but does NOT embed a libp2p
// peerID – that is only present in leaf node certificates signed by this CA.
//
// maxPathLen controls the BasicConstraints pathLenConstraint field:
//
//	-1 → no constraint (root CA, default for new CAs)
//	 0 → pathlen:0 (cannot sign intermediate CAs, only leaf certs)
//	 N → pathlen:N
func GenerateCA(certFile, keyFile, peerName string, groups []string, days, maxPathLen int) (*GeneratedCA, error) {
	if strings.TrimSpace(peerName) == "" {
		return nil, fmt.Errorf("peername is required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ca private key: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal ca private key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generate ca serial: %w", err)
	}
	now := time.Now().UTC()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   peerName,
			Organization: groups,
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte(peerName),
	}
	tpl.MaxPathLen, tpl.MaxPathLenZero = caPathLenConstraint(maxPathLen)
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("create ca certificate: %w", err)
	}
	if err := writePEMFile(certFile, "CERTIFICATE", der, 0o600); err != nil {
		return nil, err
	}
	if err := writePEMFile(keyFile, "PRIVATE KEY", pkcs8, 0o600); err != nil {
		return nil, err
	}
	return &GeneratedCA{
		PeerName: peerName,
		Groups:   groups,
		CertFile: certFile,
		KeyFile:  keyFile,
	}, nil
}

// RegenerateCACert re-signs a CA certificate from an existing private key file.
// The libp2p peerid stays stable; use this to refresh Subject fields such as Organization groups.
func RegenerateCACert(certFile, keyFile, peerName string, groups []string, days, maxPathLen int) (*GeneratedCA, error) {
	if strings.TrimSpace(peerName) == "" {
		return nil, fmt.Errorf("peername is required")
	}
	priv, err := LoadPrivateKeyFile(keyFile)
	if err != nil {
		return nil, err
	}
	edPriv, ok := priv.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("ca key %s must be ed25519", keyFile)
	}
	pub := edPriv.Public().(ed25519.PublicKey)
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generate ca serial: %w", err)
	}
	now := time.Now().UTC()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   peerName,
			Organization: groups,
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte(peerName),
	}
	tpl.MaxPathLen, tpl.MaxPathLenZero = caPathLenConstraint(maxPathLen)
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, edPriv)
	if err != nil {
		return nil, fmt.Errorf("create ca certificate: %w", err)
	}
	if err := writePEMFile(certFile, "CERTIFICATE", der, 0o600); err != nil {
		return nil, err
	}
	return &GeneratedCA{
		PeerName: peerName,
		Groups:   groups,
		CertFile: certFile,
		KeyFile:  keyFile,
	}, nil
}

// GenerateIntermediateCA creates a new CA key pair and issues a CA certificate
// signed by the parent CA identified by caCertFile/caKeyFile.
//
// maxPathLen has the same semantics as in GenerateCA.  For a CA that should
// only sign leaf node certificates (the most common case), use maxPathLen=0.
//
// The output certFile contains only the new intermediate CA certificate.
// To build a full certificate chain on leaf nodes, pass the intermediate CA
// cert file to the "issue" command with --append-ca-chain.
func GenerateIntermediateCA(certFile, keyFile, peerName string, groups []string, caCertFile, caKeyFile string, days, maxPathLen int) (*GeneratedCA, error) {
	if strings.TrimSpace(peerName) == "" {
		return nil, fmt.Errorf("peername is required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate intermediate ca private key: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal intermediate ca private key: %w", err)
	}
	caCerts, err := LoadCertificateFile(caCertFile)
	if err != nil {
		return nil, err
	}
	caKey, err := LoadPrivateKeyFile(caKeyFile)
	if err != nil {
		return nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generate intermediate ca serial: %w", err)
	}
	now := time.Now().UTC()
	pathLen, pathLenZero := caPathLenConstraint(maxPathLen)
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   peerName,
			Organization: groups,
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            pathLen,
		MaxPathLenZero:        pathLenZero,
		SubjectKeyId:          []byte(peerName),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCerts[0], pub, caKey)
	if err != nil {
		return nil, fmt.Errorf("create intermediate ca certificate: %w", err)
	}
	if err := writePEMFile(certFile, "CERTIFICATE", der, 0o600); err != nil {
		return nil, err
	}
	if err := writePEMFile(keyFile, "PRIVATE KEY", pkcs8, 0o600); err != nil {
		return nil, err
	}
	return &GeneratedCA{
		PeerName: peerName,
		Groups:   groups,
		CertFile: certFile,
		KeyFile:  keyFile,
	}, nil
}

// AppendCertChain appends all PEM-encoded certificates from srcFile to
// dstFile.  Use this after issuing a node certificate to build the full
// chain: the resulting cert file will contain [leaf, intermediate-CA, ...].
// Callers are responsible for not appending a root CA cert (roots belong in
// the node's ca_files config, not in the certificate chain).
func AppendCertChain(dstFile, srcFile string) error {
	src, err := os.ReadFile(srcFile)
	if err != nil {
		return fmt.Errorf("read chain source %s: %w", srcFile, err)
	}
	dst, err := os.OpenFile(dstFile, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open cert file %s for append: %w", dstFile, err)
	}
	defer dst.Close()
	rest := src
	for {
		block, remainder := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remainder
		if block.Type != "CERTIFICATE" {
			continue
		}
		if err := pem.Encode(dst, block); err != nil {
			return fmt.Errorf("append cert to %s: %w", dstFile, err)
		}
	}
	return nil
}

func LoadCertificateFile(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read certificate file %s: %w", path, err)
	}
	certs, err := ParseCertificates(data)
	if err != nil {
		return nil, fmt.Errorf("parse certificate file %s: %w", path, err)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("certificate file %s is empty", path)
	}
	return certs, nil
}

func ParseCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) > 0 {
		return certs, nil
	}
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		return nil, err
	}
	return []*x509.Certificate{cert}, nil
}

func LoadPrivateKeyFile(path string) (crypto.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key file %s: %w", path, err)
	}
	return ParsePrivateKey(data)
}

func ParsePrivateKey(data []byte) (crypto.PrivateKey, error) {
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = block.Bytes
		if len(rest) == 0 {
			break
		}
	}
	if key, err := x509.ParsePKCS8PrivateKey(data); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(data); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(data); err == nil {
		return key, nil
	}
	if key, err := libp2pcrypto.UnmarshalPrivateKey(data); err == nil {
		return key, nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data))); err == nil {
		if key, err := libp2pcrypto.UnmarshalPrivateKey(decoded); err == nil {
			return key, nil
		}
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(data))); err == nil {
		if key, err := libp2pcrypto.UnmarshalPrivateKey(decoded); err == nil {
			return key, nil
		}
	}
	return nil, fmt.Errorf("unsupported private key format")
}

func Libp2pPrivateKeyFromFile(path string) (libp2pcrypto.PrivKey, error) {
	key, err := LoadPrivateKeyFile(path)
	if err != nil {
		return nil, err
	}
	return Libp2pPrivateKey(key)
}

func Libp2pPrivateKey(key crypto.PrivateKey) (libp2pcrypto.PrivKey, error) {
	if priv, ok := key.(libp2pcrypto.PrivKey); ok {
		return priv, nil
	}
	if priv, ok := key.(ed25519.PrivateKey); ok {
		converted, err := libp2pcrypto.UnmarshalEd25519PrivateKey([]byte(priv))
		if err == nil {
			return converted, nil
		}
		converted, err = libp2pcrypto.UnmarshalEd25519PrivateKey(priv.Seed())
		if err == nil {
			return converted, nil
		}
	}
	priv, _, err := libp2pcrypto.KeyPairFromStdKey(key)
	if err != nil {
		return nil, fmt.Errorf("convert private key to libp2p key: %w", err)
	}
	return priv, nil
}

func Libp2pPublicKey(key crypto.PublicKey) (libp2pcrypto.PubKey, error) {
	if pub, ok := key.(libp2pcrypto.PubKey); ok {
		return pub, nil
	}
	if pub, ok := key.(ed25519.PublicKey); ok {
		return libp2pcrypto.UnmarshalEd25519PublicKey([]byte(pub))
	}
	return nil, fmt.Errorf("unsupported public key type %T", key)
}

func PeerIDFromPrivateKeyFile(path string) (string, error) {
	priv, err := Libp2pPrivateKeyFromFile(path)
	if err != nil {
		return "", err
	}
	id, err := libp2ppeer.IDFromPrivateKey(priv)
	if err != nil {
		return "", fmt.Errorf("derive peerid: %w", err)
	}
	return id.String(), nil
}

func ExtractIdentity(cert *x509.Certificate) Identity {
	identity := Identity{
		Groups:    append([]string(nil), cert.Subject.Organization...),
		Serial:    cert.SerialNumber.String(),
		NotBefore: cert.NotBefore,
		NotAfter:  cert.NotAfter,
		IsCA:      cert.IsCA,
	}
	if cert.Subject.CommonName != "" {
		identity.PeerName = cert.Subject.CommonName
	}
	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(OIDPeerName):
			identity.PeerName = string(ext.Value)
		case ext.Id.Equal(OIDPeerID):
			identity.PeerID = string(ext.Value)
		case ext.Id.Equal(OIDNodeRole):
			if s := strings.TrimSpace(string(ext.Value)); s != "" {
				identity.Roles = strings.Split(s, ",")
			}
		}
	}
	return identity
}

func MarshalIdentity(cert *x509.Certificate) ([]byte, error) {
	return json.MarshalIndent(ExtractIdentity(cert), "", "  ")
}

func VerifyCertificate(opts VerifyOptions) (*VerifyResult, error) {
	if opts.VerifyTime.IsZero() {
		opts.VerifyTime = time.Now()
	}
	certs, err := LoadCertificateFile(opts.CertFile)
	if err != nil {
		return nil, err
	}
	return verifyCertificates(certs, opts)
}

func VerifyCertificatePEM(certPEM []byte, opts VerifyOptions) (*VerifyResult, error) {
	if opts.VerifyTime.IsZero() {
		opts.VerifyTime = time.Now()
	}
	certs, err := ParseCertificates(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse certificate pem: %w", err)
	}
	return verifyCertificates(certs, opts)
}

func VerifyCertificateChain(certs []*x509.Certificate, opts VerifyOptions) (*VerifyResult, error) {
	if opts.VerifyTime.IsZero() {
		opts.VerifyTime = time.Now()
	}
	return verifyCertificates(certs, opts)
}

func verifyCertificates(certs []*x509.Certificate, opts VerifyOptions) (*VerifyResult, error) {
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates provided")
	}
	leaf := certs[0]
	if opts.RequireCA && !leaf.IsCA {
		return nil, fmt.Errorf("certificate %s is not a CA certificate", opts.CertFile)
	}
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	for _, path := range opts.CAFiles {
		loaded, err := LoadCertificateFile(path)
		if err != nil {
			return nil, err
		}
		for idx, cert := range loaded {
			if idx == 0 {
				roots.AddCert(cert)
				continue
			}
			intermediates.AddCert(cert)
		}
	}
	if len(certs) > 1 {
		for _, cert := range certs[1:] {
			intermediates.AddCert(cert)
		}
	}
	verifyOpts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   opts.VerifyTime,
	}
	if _, err := leaf.Verify(verifyOpts); err != nil {
		return nil, fmt.Errorf("verify certificate chain: %w", err)
	}
	identity := ExtractIdentity(leaf)
	result := &VerifyResult{Identity: identity, ChainVerified: true}
	if opts.KeyFile != "" {
		peerID, err := PeerIDFromPrivateKeyFile(opts.KeyFile)
		if err != nil {
			return nil, err
		}
		if identity.PeerID != "" && identity.PeerID != peerID {
			return nil, fmt.Errorf("peerid mismatch: cert=%s key=%s", identity.PeerID, peerID)
		}
		result.KeyMatched = true
		result.Identity.PeerID = peerIDIfEmpty(identity.PeerID, peerID)
	}
	if len(opts.CRLFiles) > 0 {
		for _, crlPath := range opts.CRLFiles {
			matched, err := CertificateRevoked(leaf, crlPath)
			if err != nil {
				return nil, err
			}
			if matched {
				return nil, fmt.Errorf("certificate revoked by %s", crlPath)
			}
		}
		result.CRLChecked = true
	}
	if opts.Revocations != nil {
		for _, cert := range certs {
			if opts.Revocations.IsRevoked(cert) {
				return nil, fmt.Errorf("certificate %s revoked", cert.SerialNumber)
			}
		}
		result.CRLChecked = true
	}
	return result, nil
}

func CreateCSR(keyFile, peerName string, groups []string, peerID string, roles []string) ([]byte, error) {
	key, err := LoadPrivateKeyFile(keyFile)
	if err != nil {
		return nil, err
	}
	if peerID == "" {
		peerID, err = PeerIDFromPrivateKeyFile(keyFile)
		if err != nil {
			return nil, err
		}
	}
	exts := []pkix.Extension{
		{Id: OIDPeerName, Value: []byte(peerName)},
		{Id: OIDPeerID, Value: []byte(peerID)},
	}
	if len(roles) > 0 {
		exts = append(exts, pkix.Extension{
			Id:    OIDNodeRole,
			Value: []byte(strings.Join(roles, ",")),
		})
	}
	tpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   peerName,
			Organization: groups,
		},
		ExtraExtensions: exts,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
	if err != nil {
		return nil, fmt.Errorf("create csr: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), nil
}

func SignCSR(caCertFile, caKeyFile, csrFile, outFile string, days int) error {
	csrPEM, err := os.ReadFile(csrFile)
	if err != nil {
		return fmt.Errorf("read csr: %w", err)
	}
	return signCSRPEM(caCertFile, caKeyFile, csrPEM, outFile, days)
}

// signCSRPEM signs a CSR supplied as PEM bytes and writes the certificate to outFile.
func signCSRPEM(caCertFile, caKeyFile string, csrPEM []byte, outFile string, days int) error {
	caCerts, err := LoadCertificateFile(caCertFile)
	if err != nil {
		return err
	}
	caKey, err := LoadPrivateKeyFile(caKeyFile)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return fmt.Errorf("invalid csr PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse csr: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("check csr signature: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return fmt.Errorf("generate serial: %w", err)
	}
	now := time.Now().UTC()
	tpl := &x509.Certificate{
		SerialNumber:    serial,
		Subject:         csr.Subject,
		NotBefore:       now.Add(-5 * time.Minute),
		NotAfter:        now.Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		ExtraExtensions: copyExtensions(csr.Extensions),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCerts[0], csr.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("sign certificate: %w", err)
	}
	if err := os.WriteFile(outFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return fmt.Errorf("write certificate %s: %w", outFile, err)
	}
	return nil
}

// IssueNodeCert combines keygen + CSR creation + signing into one step.
// It writes the private key to keyFile when it does not already exist and
// writes the signed certificate to certFile, returning the derived peerID.
// If keyFile already exists, the existing private key is reused so the node
// identity remains stable across certificate re-issuance. Pass roles to embed
// OIDNodeRole in the cert; nil or empty means no role extension is written.
func IssueNodeCert(keyFile, certFile, peerName string, groups []string, caCertFile, caKeyFile string, days int, roles []string) (string, error) {
	var peerID string
	if _, err := os.Stat(keyFile); err == nil {
		peerID, err = PeerIDFromPrivateKeyFile(keyFile)
		if err != nil {
			return "", err
		}
	} else {
		if !os.IsNotExist(err) {
			return "", err
		}
		peerID, err = GenerateNodeKey(keyFile)
		if err != nil {
			return "", err
		}
	}
	csrPEM, err := CreateCSR(keyFile, peerName, groups, peerID, roles)
	if err != nil {
		return "", err
	}
	if err := signCSRPEM(caCertFile, caKeyFile, csrPEM, certFile, days); err != nil {
		return "", err
	}
	return peerID, nil
}

func CertificateRevoked(cert *x509.Certificate, crlFile string) (bool, error) {
	data, err := os.ReadFile(crlFile)
	if err != nil {
		return false, fmt.Errorf("read crl %s: %w", crlFile, err)
	}
	block, _ := pem.Decode(data)
	if block != nil {
		data = block.Bytes
	}
	revocations, err := x509.ParseRevocationList(data)
	if err != nil {
		return false, fmt.Errorf("parse crl %s: %w", crlFile, err)
	}
	for _, revoked := range revocations.RevokedCertificateEntries {
		if revoked.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return true, nil
		}
	}
	return false, nil
}

func GenerateCRL(caCertFile, caKeyFile, outFile string, serials []string, nextUpdate time.Time) error {
	caCerts, err := LoadCertificateFile(caCertFile)
	if err != nil {
		return err
	}
	caKey, err := LoadPrivateKeyFile(caKeyFile)
	if err != nil {
		return err
	}
	var revoked []RevokedSerial
	now := time.Now().UTC()
	for _, serialStr := range serials {
		serialStr = strings.TrimSpace(serialStr)
		if serialStr == "" {
			continue
		}
		revoked = append(revoked, RevokedSerial{Serial: serialStr, RevokedAt: now})
	}
	// A time-based CRL number keeps successive offline CRLs ordered so that
	// member-sync gossip always prefers the newest one.
	der, err := CreateCRLDER(caCerts[0], caKey, revoked, big.NewInt(now.UnixNano()), now, nextUpdate)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outFile), 0o755); err != nil && filepath.Dir(outFile) != "." {
		return fmt.Errorf("ensure crl directory: %w", err)
	}
	return os.WriteFile(outFile, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o600)
}

func firstString(items []string) string {
	if len(items) == 0 {
		return ""
	}
	return items[0]
}

func nonEmptyStrings(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return []string{value}
}

func peerIDIfEmpty(current, fallback string) string {
	if current != "" {
		return current
	}
	return fallback
}

func copyExtensions(exts []pkix.Extension) []pkix.Extension {
	if len(exts) == 0 {
		return nil
	}
	out := make([]pkix.Extension, 0, len(exts))
	for _, ext := range exts {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		out = append(out, ext)
	}
	return out
}

func MarshalJSON(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}

func PublicKeyAlgorithmName(key crypto.PrivateKey) string {
	switch key.(type) {
	case ed25519.PrivateKey:
		return "ed25519"
	case *rsa.PrivateKey:
		return "rsa"
	case *ecdsa.PrivateKey:
		return "ecdsa"
	case libp2pcrypto.PrivKey:
		return "libp2p"
	default:
		return fmt.Sprintf("%T", key)
	}
}

func writePEMFile(path, blockType string, bytes []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil && filepath.Dir(path) != "." {
		return fmt.Errorf("ensure output directory for %s: %w", path, err)
	}
	buf := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: bytes})
	if err := os.WriteFile(path, buf, mode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
