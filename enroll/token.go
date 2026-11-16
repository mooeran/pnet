package enroll

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"
)

const tokenScheme = "pnetjoin"

// Token is the join credential handed to a new node:
//
//	pnetjoin://<host:port>?ca=sha256:<hex>&peer=<server peername>[&key=<authkey>]
//
// The CA fingerprint pins the trust anchor so the first contact needs no TOFU;
// peer pins which member node is allowed to act as the enroll server.
type Token struct {
	Server         string
	CAFingerprint  string
	ServerPeerName string
	AuthKey        string
}

// CAFingerprint returns "sha256:<hex>" of the certificate DER.
func CAFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func ParseToken(raw string) (Token, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return Token{}, fmt.Errorf("parse join token: %w", err)
	}
	if u.Scheme != tokenScheme {
		return Token{}, fmt.Errorf("join token must start with %s://", tokenScheme)
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return Token{}, fmt.Errorf("join token server must be host:port: %w", err)
	}
	q := u.Query()
	tok := Token{
		Server:         u.Host,
		CAFingerprint:  strings.ToLower(q.Get("ca")),
		ServerPeerName: q.Get("peer"),
		AuthKey:        q.Get("key"),
	}
	if !strings.HasPrefix(tok.CAFingerprint, "sha256:") || len(tok.CAFingerprint) != len("sha256:")+64 {
		return Token{}, fmt.Errorf("join token ca must be sha256:<64 hex>")
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(tok.CAFingerprint, "sha256:")); err != nil {
		return Token{}, fmt.Errorf("join token ca: %w", err)
	}
	if tok.ServerPeerName == "" {
		return Token{}, fmt.Errorf("join token is missing peer")
	}
	return tok, nil
}

func (t Token) String() string {
	q := url.Values{}
	q.Set("ca", t.CAFingerprint)
	q.Set("peer", t.ServerPeerName)
	if t.AuthKey != "" {
		q.Set("key", t.AuthKey)
	}
	return (&url.URL{Scheme: tokenScheme, Host: t.Server, RawQuery: q.Encode()}).String()
}
