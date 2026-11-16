// Package certholder keeps the node's TLS certificate in memory and lets it be
// swapped atomically after renewal. biztls, bizidentity and member-sync read
// the current certificate through a Holder so a renewed certificate is used
// for new handshakes and announcements without restarting the host.
package certholder

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sync"
	"sync/atomic"

	"pnet/pki"
)

type state struct {
	cert    *tls.Certificate
	certPEM []byte
}

type Holder struct {
	certFile string
	keyFile  string
	peerID   string

	cur atomic.Pointer[state]

	mu   sync.Mutex
	subs []func(*x509.Certificate)
}

// Load reads certFile/keyFile and checks the certificate is bound to peerID
// (when peerID is non-empty and the certificate carries one).
func Load(certFile, keyFile, peerID string) (*Holder, error) {
	h := &Holder{certFile: certFile, keyFile: keyFile, peerID: peerID}
	st, err := h.read()
	if err != nil {
		return nil, err
	}
	h.cur.Store(st)
	return h, nil
}

func (h *Holder) read() (*state, error) {
	certPEM, err := os.ReadFile(h.certFile)
	if err != nil {
		return nil, fmt.Errorf("read node certificate %s: %w", h.certFile, err)
	}
	keyPEM, err := os.ReadFile(h.keyFile)
	if err != nil {
		return nil, fmt.Errorf("read node key %s: %w", h.keyFile, err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load tls key pair: %w", err)
	}
	certs, err := pki.ParseCertificates(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse node certificate: %w", err)
	}
	cert.Leaf = certs[0]
	if identity := pki.ExtractIdentity(certs[0]); h.peerID != "" && identity.PeerID != "" && identity.PeerID != h.peerID {
		return nil, fmt.Errorf("local cert peerid mismatch: cert=%s host=%s", identity.PeerID, h.peerID)
	}
	return &state{cert: &cert, certPEM: certPEM}, nil
}

// Certificate returns the current TLS certificate (leaf + chain).
func (h *Holder) Certificate() *tls.Certificate {
	return h.cur.Load().cert
}

// Leaf returns the current leaf certificate.
func (h *Holder) Leaf() *x509.Certificate {
	return h.cur.Load().cert.Leaf
}

// CertPEM returns the PEM bytes of the current certificate chain.
func (h *Holder) CertPEM() []byte {
	return h.cur.Load().certPEM
}

// CertFile returns the path the holder reloads from.
func (h *Holder) CertFile() string {
	return h.certFile
}

// Reload re-reads the certificate files and swaps them in. The previous
// certificate stays active when the new files are invalid.
func (h *Holder) Reload() error {
	st, err := h.read()
	if err != nil {
		return err
	}
	h.cur.Store(st)
	h.mu.Lock()
	subs := append(([]func(*x509.Certificate))(nil), h.subs...)
	h.mu.Unlock()
	for _, fn := range subs {
		fn(st.cert.Leaf)
	}
	return nil
}

// OnChange registers fn to run after each successful Reload.
func (h *Holder) OnChange(fn func(*x509.Certificate)) {
	h.mu.Lock()
	h.subs = append(h.subs, fn)
	h.mu.Unlock()
}

// GetCertificate adapts the holder to tls.Config.GetCertificate.
func (h *Holder) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return h.Certificate(), nil
}

// GetClientCertificate adapts the holder to tls.Config.GetClientCertificate.
func (h *Holder) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return h.Certificate(), nil
}
