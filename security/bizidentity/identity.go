package bizidentity

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"sync"

	"pnet/pki"
	"pnet/security/certholder"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/sec"
)

const alpn = "libp2p"

type Identity struct {
	localPeer  libp2ppeer.ID
	localCert  *certholder.Holder
	verifyOpts pki.VerifyOptions

	verified sync.Map
}

// New builds the QUIC identity. See biztls.New for the holder/revocations
// semantics.
func New(localPeer libp2ppeer.ID, localCert *certholder.Holder, caFiles, crlFiles []string, revocations *pki.CRLSet) (*Identity, error) {
	if localCert == nil {
		return nil, fmt.Errorf("bizidentity: local certificate holder is required")
	}
	return &Identity{
		localPeer: localPeer,
		localCert: localCert,
		verifyOpts: pki.VerifyOptions{
			CAFiles:     append([]string(nil), caFiles...),
			CRLFiles:    append([]string(nil), crlFiles...),
			Revocations: revocations,
		},
	}, nil
}

func (i *Identity) ConfigForPeer(expected libp2ppeer.ID) (*tls.Config, <-chan libp2pcrypto.PubKey) {
	keyCh := make(chan libp2pcrypto.PubKey, 1)
	conf := &tls.Config{
		GetCertificate:       i.localCert.GetCertificate,
		GetClientCertificate: i.localCert.GetClientCertificate,
		ClientAuth:           tls.RequireAnyClientCert,
		InsecureSkipVerify:   true,
		MinVersion:           tls.VersionTLS13,
		NextProtos:           []string{alpn},
	}
	conf.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		defer close(keyCh)
		pubKey, _, _, err := i.VerifyRawCerts(rawCerts, expected)
		if err != nil {
			return err
		}
		keyCh <- pubKey
		return nil
	}
	return conf, keyCh
}

func (i *Identity) VerifyRawCerts(rawCerts [][]byte, expected libp2ppeer.ID) (libp2pcrypto.PubKey, libp2ppeer.ID, pki.Identity, error) {
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, "", pki.Identity{}, fmt.Errorf("parse peer certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	return i.VerifyCertChain(certs, expected)
}

func (i *Identity) VerifyCertChain(certs []*x509.Certificate, expected libp2ppeer.ID) (libp2pcrypto.PubKey, libp2ppeer.ID, pki.Identity, error) {
	verifyResult, err := pki.VerifyCertificateChain(certs, i.verifyOpts)
	if err != nil {
		return nil, "", pki.Identity{}, err
	}
	pubKey, err := pki.Libp2pPublicKey(certs[0].PublicKey)
	if err != nil {
		return nil, "", pki.Identity{}, err
	}
	remotePeer, err := libp2ppeer.IDFromPublicKey(pubKey)
	if err != nil {
		return nil, "", pki.Identity{}, fmt.Errorf("derive peerid from certificate public key: %w", err)
	}
	if verifyResult.Identity.PeerID != "" && verifyResult.Identity.PeerID != remotePeer.String() {
		return nil, "", pki.Identity{}, fmt.Errorf("peerid mismatch: cert=%s pubkey=%s", verifyResult.Identity.PeerID, remotePeer)
	}
	if expected != "" && expected != remotePeer {
		return nil, "", pki.Identity{}, sec.ErrPeerIDMismatch{Expected: expected, Actual: remotePeer}
	}
	verifyResult.Identity.PeerID = remotePeer.String()
	i.verified.Store(remotePeer, verifyResult.Identity)
	return pubKey, remotePeer, verifyResult.Identity, nil
}

func (i *Identity) RemotePublicKeyFromCertChain(chain []*x509.Certificate) (libp2pcrypto.PubKey, error) {
	pubKey, _, _, err := i.VerifyCertChain(chain, "")
	return pubKey, err
}

func (i *Identity) VerifyIdentityFromCertChain(chain []*x509.Certificate, expected libp2ppeer.ID) (pki.Identity, error) {
	_, _, identity, err := i.VerifyCertChain(chain, expected)
	return identity, err
}

func (i *Identity) VerifiedIdentity(remote libp2ppeer.ID) (pki.Identity, bool) {
	value, ok := i.verified.Load(remote)
	if !ok {
		return pki.Identity{}, false
	}
	identity, ok := value.(pki.Identity)
	return identity, ok
}

func (i *Identity) DeleteVerifiedIdentity(remote libp2ppeer.ID) {
	i.verified.Delete(remote)
}
