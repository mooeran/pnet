package biztls

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"sync"

	"pnet/pki"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
)

const ID = protocol.ID("/pnet/biztls/1.0.0")

// SecureTransport is the subset of sec.SecureTransport that the biztls
// Transport implements. It is used in run.go so the obfuscation wrapper and
// the plain Transport can be used interchangeably via libp2p.Security().
type SecureTransport interface {
	sec.SecureTransport
}

type Transport struct {
	protocolID protocol.ID
	localPeer  libp2ppeer.ID
	localCert  tls.Certificate
	verifyOpts pki.VerifyOptions

	verified sync.Map
}

type conn struct {
	*tls.Conn

	localPeer       libp2ppeer.ID
	remotePeer      libp2ppeer.ID
	remotePubKey    libp2pcrypto.PubKey
	connectionState network.ConnectionState
}

var _ sec.SecureTransport = (*Transport)(nil)
var _ sec.SecureConn = (*conn)(nil)

func New(localPeer libp2ppeer.ID, localKey libp2pcrypto.PrivKey, certFile, keyFile string, caFiles, crlFiles []string) (*Transport, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("read node certificate %s: %w", certFile, err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read node key %s: %w", keyFile, err)
	}
	localCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load tls key pair: %w", err)
	}
	certs, err := pki.ParseCertificates(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse node certificate: %w", err)
	}
	localCert.Leaf = certs[0]
	if localIdentity := pki.ExtractIdentity(certs[0]); localIdentity.PeerID != "" && localIdentity.PeerID != localPeer.String() {
		return nil, fmt.Errorf("local cert peerid mismatch: cert=%s host=%s", localIdentity.PeerID, localPeer)
	}
	return &Transport{
		protocolID: ID,
		localPeer:  localPeer,
		localCert:  localCert,
		verifyOpts: pki.VerifyOptions{
			CAFiles:  append([]string(nil), caFiles...),
			CRLFiles: append([]string(nil), crlFiles...),
		},
	}, nil
}

func (t *Transport) ID() protocol.ID {
	return t.protocolID
}

func (t *Transport) SecureInbound(ctx context.Context, insecure net.Conn, expected libp2ppeer.ID) (sec.SecureConn, error) {
	return t.secure(ctx, insecure, expected, true)
}

func (t *Transport) SecureOutbound(ctx context.Context, insecure net.Conn, expected libp2ppeer.ID) (sec.SecureConn, error) {
	return t.secure(ctx, insecure, expected, false)
}

func (t *Transport) VerifiedIdentity(remote libp2ppeer.ID) (pki.Identity, bool) {
	value, ok := t.verified.Load(remote)
	if !ok {
		return pki.Identity{}, false
	}
	identity, ok := value.(pki.Identity)
	return identity, ok
}

func (t *Transport) DeleteVerifiedIdentity(remote libp2ppeer.ID) {
	t.verified.Delete(remote)
}

func (t *Transport) WebsocketServerTLSConfig() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{t.localCert},
		MinVersion:   tls.VersionTLS13,
	}
}

func (t *Transport) WebsocketClientTLSConfig() *tls.Config {
	return &tls.Config{
		Certificates:       []tls.Certificate{t.localCert},
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	}
}

func (t *Transport) secure(ctx context.Context, insecure net.Conn, expected libp2ppeer.ID, inbound bool) (sec.SecureConn, error) {
	var remotePub libp2pcrypto.PubKey
	var remotePeer libp2ppeer.ID

	verifyPeer := func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		pub, remote, identity, err := t.verifyRemoteCertificates(rawCerts, expected)
		if err != nil {
			return err
		}
		remotePub = pub
		remotePeer = remote
		identity.PeerID = remote.String()
		t.verified.Store(remote, identity)
		return nil
	}

	config := &tls.Config{
		Certificates:          []tls.Certificate{t.localCert},
		ClientAuth:            tls.RequireAnyClientCert,
		InsecureSkipVerify:    true,
		MinVersion:            tls.VersionTLS13,
		NextProtos:            []string{string(t.protocolID)},
		VerifyPeerCertificate: verifyPeer,
	}
	var tlsConn *tls.Conn
	if inbound {
		tlsConn = tls.Server(insecure, config)
	} else {
		tlsConn = tls.Client(insecure, config)
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if remotePub == nil {
		return nil, fmt.Errorf("biztls handshake completed without verified remote public key")
	}
	return &conn{
		Conn:         tlsConn,
		localPeer:    t.localPeer,
		remotePeer:   remotePeer,
		remotePubKey: remotePub,
		connectionState: network.ConnectionState{
			Security: t.protocolID,
		},
	}, nil
}

func (t *Transport) verifyRemoteCertificates(rawCerts [][]byte, expected libp2ppeer.ID) (libp2pcrypto.PubKey, libp2ppeer.ID, pki.Identity, error) {
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, "", pki.Identity{}, fmt.Errorf("parse peer certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	verifyResult, err := pki.VerifyCertificateChain(certs, t.verifyOpts)
	if err != nil {
		return nil, "", pki.Identity{}, err
	}
	remotePub, err := publicKeyFromCertificate(certs[0])
	if err != nil {
		return nil, "", pki.Identity{}, err
	}
	remotePeer, err := libp2ppeer.IDFromPublicKey(remotePub)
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
	return remotePub, remotePeer, verifyResult.Identity, nil
}

func publicKeyFromCertificate(cert *x509.Certificate) (libp2pcrypto.PubKey, error) {
	switch pub := cert.PublicKey.(type) {
	case ed25519.PublicKey:
		return libp2pcrypto.UnmarshalEd25519PublicKey([]byte(pub))
	default:
		return nil, fmt.Errorf("unsupported certificate public key type %T", cert.PublicKey)
	}
}

func (c *conn) LocalPeer() libp2ppeer.ID {
	return c.localPeer
}

func (c *conn) RemotePeer() libp2ppeer.ID {
	return c.remotePeer
}

func (c *conn) RemotePublicKey() libp2pcrypto.PubKey {
	return c.remotePubKey
}

func (c *conn) ConnState() network.ConnectionState {
	return c.connectionState
}
