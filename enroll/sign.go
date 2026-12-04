package enroll

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"pnet/pki"
)

const (
	renewSkew = 5 * time.Minute

	purposeEnroll = "enroll"
	purposeRenew  = "renew"
)

// signedResponse is the body of every successful enroll HTTP response.
// Signature covers Purpose, Nonce and Body, made with the key of the first
// certificate in SignerCertPEM. That certificate must be an issuing CA.
type signedResponse struct {
	Purpose       string          `json:"purpose"`
	Nonce         int64           `json:"nonce"`
	Body          json.RawMessage `json:"body"`
	SignerCertPEM string          `json:"signer_cert"`
	Signature     string          `json:"signature"`
}

type bundleAuth struct {
	PeerName       string    `json:"peername"`
	PeerID         string    `json:"peerid"`
	Groups         []string  `json:"groups"`
	NotAfter       int64     `json:"not_after"`
	CertPEM        string    `json:"cert"`
	CAFiles        []string  `json:"ca_files"`
	CRLs           []CRLBlob `json:"crls"`
	ConfigYAML     string    `json:"config"`
	ServerPeerName string    `json:"server_peername"`
}

type bundleAuthRename struct {
	PeerName           string    `json:"peername"`
	PeerID             string    `json:"peerid"`
	Groups             []string  `json:"groups"`
	NotAfter           int64     `json:"not_after"`
	CertPEM            string    `json:"cert"`
	CAFiles            []string  `json:"ca_files"`
	CRLs               []CRLBlob `json:"crls"`
	ConfigYAML         string    `json:"config"`
	ServerPeerName     string    `json:"server_peername"`
	RenameFromPeerName string    `json:"rename_from_peername"`
	RenameFromSerial   string    `json:"rename_from_serial"`
}

func bundlePayload(b *Bundle) ([]byte, error) {
	if b.RenameFromPeerName != "" || b.RenameFromSerial != "" {
		return bundlePayloadRename(b)
	}
	groups, crls, cas := b.Groups, b.CRLs, b.CAFiles
	if groups == nil {
		groups = []string{}
	}
	if crls == nil {
		crls = []CRLBlob{}
	}
	if cas == nil {
		cas = []string{}
	}
	return json.Marshal(bundleAuth{
		PeerName:       b.PeerName,
		PeerID:         b.PeerID,
		Groups:         groups,
		NotAfter:       b.NotAfter.Unix(),
		CertPEM:        b.CertPEM,
		CAFiles:        cas,
		CRLs:           crls,
		ConfigYAML:     b.ConfigYAML,
		ServerPeerName: b.ServerPeerName,
	})
}

func bundlePayloadRename(b *Bundle) ([]byte, error) {
	groups, crls, cas := b.Groups, b.CRLs, b.CAFiles
	if groups == nil {
		groups = []string{}
	}
	if crls == nil {
		crls = []CRLBlob{}
	}
	if cas == nil {
		cas = []string{}
	}
	return json.Marshal(bundleAuthRename{
		PeerName:           b.PeerName,
		PeerID:             b.PeerID,
		Groups:             groups,
		NotAfter:           b.NotAfter.Unix(),
		CertPEM:            b.CertPEM,
		CAFiles:            cas,
		CRLs:               crls,
		ConfigYAML:         b.ConfigYAML,
		ServerPeerName:     b.ServerPeerName,
		RenameFromPeerName: b.RenameFromPeerName,
		RenameFromSerial:   b.RenameFromSerial,
	})
}

func responsePayload(purpose string, nonce int64, body []byte) []byte {
	return append([]byte(fmt.Sprintf("%s\n%d\n", purpose, nonce)), body...)
}

func isIssuingCA(cert *x509.Certificate) bool {
	return cert != nil && cert.IsCA && cert.BasicConstraintsValid && cert.KeyUsage&x509.KeyUsageCertSign != 0
}

func signBytes(key ed25519.PrivateKey, payload []byte) (string, error) {
	sig, err := key.Sign(rand.Reader, payload, crypto.Hash(0))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

func verifyEd25519(pub ed25519.PublicKey, payload []byte, sigB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) == 0 || !ed25519.Verify(pub, payload, sig) {
		return fmt.Errorf("invalid signature")
	}
	return nil
}

// verifyResponseSignature checks that payload was signed by the first
// certificate in signerPEM and that certificate chains to roots. When pin is
// set, signerPEM must contain the certificate with that fingerprint and the
// chain has to end at it.
func verifyResponseSignature(signerPEM string, payload []byte, sigB64, pin string, roots []*x509.Certificate) error {
	certs, err := parseCertPEMs(signerPEM)
	if err != nil {
		return fmt.Errorf("enroll signer certificate: %w", err)
	}
	pub, ok := certs[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("enroll signer certificate is not ed25519")
	}
	if err := verifyEd25519(pub, payload, sigB64); err != nil {
		return fmt.Errorf("enroll response signature: %w", err)
	}
	if !isIssuingCA(certs[0]) {
		return fmt.Errorf("enroll response signer is not an issuing CA")
	}
	return verifySignerChain(certs, pin, roots)
}

func verifySignerChain(certs []*x509.Certificate, pin string, roots []*x509.Certificate) error {
	pool := x509.NewCertPool()
	for _, root := range roots {
		pool.AddCert(root)
	}
	pinned := pin == ""
	for _, cert := range certs {
		if pin != "" && CAFingerprint(cert) == pin {
			pool.AddCert(cert)
			pinned = true
		}
	}
	if !pinned {
		return fmt.Errorf("enroll response signer does not include the pinned CA")
	}
	inter := x509.NewCertPool()
	for _, cert := range certs[1:] {
		inter.AddCert(cert)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         pool,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("enroll signer certificate: %w", err)
	}
	return nil
}

// AttachBundleSignature signs the bundle payload with priv (tests and tooling).
// MarshalSignedEnrollResponse encodes a signed HTTP enroll/poll response body (tests and tooling).
func MarshalSignedEnrollResponse(resp *EnrollResponse, issuerKey ed25519.PrivateKey, signerPEM string, nonce int64) ([]byte, error) {
	body, err := json.Marshal(resp)
	if err != nil {
		return nil, err
	}
	sig, err := signBytes(issuerKey, responsePayload(purposeEnroll, nonce, body))
	if err != nil {
		return nil, err
	}
	return json.Marshal(signedResponse{
		Purpose: purposeEnroll, Nonce: nonce, Body: body,
		SignerCertPEM: signerPEM, Signature: sig,
	})
}

// MarshalSignedRenewResponse encodes a signed HTTP renew-check/renew response body.
func MarshalSignedRenewResponse(bundle *Bundle, issuerKey ed25519.PrivateKey, signerPEM string, nonce int64) ([]byte, error) {
	body, err := json.Marshal(RenewResponse{Bundle: bundle})
	if err != nil {
		return nil, err
	}
	sig, err := signBytes(issuerKey, responsePayload(purposeRenew, nonce, body))
	if err != nil {
		return nil, err
	}
	return json.Marshal(signedResponse{
		Purpose: purposeRenew, Nonce: nonce, Body: body,
		SignerCertPEM: signerPEM, Signature: sig,
	})
}

func AttachBundleSignature(b *Bundle, priv ed25519.PrivateKey) error {
	payload, err := bundlePayload(b)
	if err != nil {
		return err
	}
	sig, err := signBytes(priv, payload)
	if err != nil {
		return err
	}
	b.Signature = sig
	return nil
}

func verifyBundleSignature(b *Bundle, roots []*x509.Certificate) error {
	if b == nil {
		return fmt.Errorf("missing bundle")
	}
	payload, err := bundlePayload(b)
	if err != nil {
		return err
	}
	chain, err := parseCertPEMs(b.CertPEM)
	if err != nil {
		return fmt.Errorf("bundle certificate: %w", err)
	}
	candidates := append(append([]*x509.Certificate{}, chain...), roots...)
	pool := x509.NewCertPool()
	inter := x509.NewCertPool()
	for _, cert := range roots {
		pool.AddCert(cert)
	}
	for _, cert := range candidates {
		inter.AddCert(cert)
	}
	for _, cert := range candidates {
		pub, ok := cert.PublicKey.(ed25519.PublicKey)
		if !ok || !isIssuingCA(cert) || verifyEd25519(pub, payload, b.Signature) != nil {
			continue
		}
		if _, err := cert.Verify(x509.VerifyOptions{
			Roots:         pool,
			Intermediates: inter,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err == nil {
			return nil
		}
	}
	return fmt.Errorf("bundle signature is not from the pinned CA")
}

func parseCertPEMs(pem string) ([]*x509.Certificate, error) {
	certs, err := pki.ParseCertificates([]byte(pem))
	if err != nil || len(certs) == 0 {
		if err == nil {
			err = fmt.Errorf("empty")
		}
		return nil, err
	}
	return certs, nil
}

// SignRenewRequest proves possession of the current node key. The signature
// covers the CSR, the current certificate, the expected server peername and a
// unix timestamp.
func SignRenewRequest(key crypto.Signer, certPEM, csrPEM []byte, serverPeerName string, now time.Time) (RenewRequest, error) {
	req := RenewRequest{
		CSRPEM:         string(csrPEM),
		CertPEM:        string(certPEM),
		ServerPeerName: serverPeerName,
		Timestamp:      now.Unix(),
	}
	sig, err := key.Sign(rand.Reader, renewMessage(req), crypto.Hash(0))
	if err != nil {
		return RenewRequest{}, err
	}
	req.Signature = base64.StdEncoding.EncodeToString(sig)
	return req, nil
}

func renewMessage(req RenewRequest) []byte {
	return []byte(fmt.Sprintf("pnet-enroll-renew\n%d\n%s\n%s\n%s", req.Timestamp, req.ServerPeerName, req.CertPEM, req.CSRPEM))
}

func verifyRenewRequest(req RenewRequest, cert *x509.Certificate, now time.Time) error {
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("node certificate is not ed25519")
	}
	if err := verifyEd25519(pub, renewMessage(req), req.Signature); err != nil {
		return fmt.Errorf("renewal signature: %w", err)
	}
	age := now.Sub(time.Unix(req.Timestamp, 0))
	if age < 0 {
		age = -age
	}
	if age > renewSkew {
		return fmt.Errorf("renewal timestamp is outside the allowed skew")
	}
	return nil
}
