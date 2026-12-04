package enroll

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"pnet/pki"
)

const maxResponseBody = 4 << 20

// Client talks to an enroll server over HTTP. Trust is the issuing CA's
// signature on each response: a join token pins that CA by fingerprint, and
// renewal pins it via the node's ca_files. useTLS dials HTTPS and does not
// verify the outer certificate, for a TLS terminator in front of the server.
type Client struct {
	base           string
	http           *http.Client
	pin            string
	roots          []*x509.Certificate
	serverPeerName string
	nonce          int64
}

// NewJoinClient trusts only the CA whose fingerprint is in tok.
// Each client draws one nonce and requires every enroll and poll response to
// echo it, so a captured approval cannot be installed by a later join.
func NewJoinClient(tok Token) *Client {
	c := newClient(tok.Server, tok.TLS, tok.CAFingerprint, nil, tok.ServerPeerName)
	c.nonce = newEnrollNonce()
	return c
}

// SetEnrollNonce pins the enroll/poll nonce (for deterministic tests).
func (c *Client) SetEnrollNonce(n int64) {
	if n != 0 {
		c.nonce = n
	}
}

// EnrollNonce returns the client's enroll nonce.
func (c *Client) EnrollNonce() int64 {
	return c.nonce
}

// NewRenewClient trusts roots. The renewal request itself carries proof of
// possession of the current private key.
func NewRenewClient(server, serverPeerName string, roots []*x509.Certificate, useTLS bool) *Client {
	return newClient(server, useTLS, "", roots, serverPeerName)
}

func newEnrollNonce() int64 {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		n := time.Now().UnixNano()
		if n == 0 {
			return 1
		}
		return n
	}
	n := int64(binary.BigEndian.Uint64(buf[:]) & (1<<63 - 1))
	if n == 0 {
		return 1
	}
	return n
}

func newClient(server string, useTLS bool, pin string, roots []*x509.Certificate, serverPeerName string) *Client {
	scheme := "http"
	var transport http.RoundTripper = &http.Transport{Proxy: http.ProxyFromEnvironment}
	if useTLS {
		scheme = "https"
		transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			// The outer certificate is not a trust anchor. Authenticity is the
			// CA signature on the response body.
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true},
		}
	}
	return &Client{
		base:           scheme + "://" + server,
		http:           &http.Client{Timeout: maxPollWait + 30*time.Second, Transport: transport},
		pin:            pin,
		roots:          roots,
		serverPeerName: serverPeerName,
	}
}

func (c *Client) Enroll(ctx context.Context, req EnrollRequest) (*EnrollResponse, error) {
	req.Nonce = c.nonce
	var resp EnrollResponse
	if err := c.do(ctx, http.MethodPost, PathEnroll, "", req, purposeEnroll, c.nonce, &resp); err != nil {
		return nil, err
	}
	if err := c.checkServerPeer(resp.ServerPeerName); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) Poll(ctx context.Context, id, pollToken string, wait time.Duration) (*EnrollResponse, error) {
	path := PathEnrollStatus + url.PathEscape(id) + "?wait=" + url.QueryEscape(wait.String())
	var resp EnrollResponse
	if err := c.do(ctx, http.MethodGet, path, pollToken, nil, purposeEnroll, c.nonce, &resp); err != nil {
		return nil, err
	}
	if err := c.checkServerPeer(resp.ServerPeerName); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) checkServerPeer(got string) error {
	if got != c.serverPeerName {
		return fmt.Errorf("server peername %q != expected %q", got, c.serverPeerName)
	}
	return nil
}

func (c *Client) Renew(ctx context.Context, req RenewRequest) (*Bundle, error) {
	var resp RenewResponse
	if err := c.do(ctx, http.MethodPost, PathRenew, "", req, purposeRenew, req.Timestamp, &resp); err != nil {
		return nil, err
	}
	if resp.Bundle == nil {
		return nil, fmt.Errorf("renew response has no bundle")
	}
	if err := c.verifyRenewBundle(resp.Bundle); err != nil {
		return nil, err
	}
	return resp.Bundle, nil
}

// RenewCheck asks the enroll server whether the node's current certificate
// should be replaced (due to group changes, supersession, or renewal window).
// It returns (nil, nil) when the certificate is up to date.
func (c *Client) RenewCheck(ctx context.Context, req RenewRequest) (*Bundle, error) {
	var resp RenewResponse
	if err := c.do(ctx, http.MethodPost, PathRenewCheck, "", req, purposeRenew, req.Timestamp, &resp); err != nil {
		return nil, err
	}
	if resp.UpToDate && resp.Bundle == nil {
		return nil, nil
	}
	if resp.Bundle == nil {
		return nil, fmt.Errorf("renew check response has no bundle")
	}
	if err := c.verifyRenewBundle(resp.Bundle); err != nil {
		return nil, err
	}
	return resp.Bundle, nil
}

func (c *Client) verifyRenewBundle(bundle *Bundle) error {
	if bundle.ServerPeerName != c.serverPeerName {
		return fmt.Errorf("server peername %q != expected %q", bundle.ServerPeerName, c.serverPeerName)
	}
	return verifyBundleSignature(bundle, c.roots)
}

// HTTPError is a non-2xx answer from the server.
type HTTPError struct {
	Status  int
	Message string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("enroll server: %s (HTTP %d)", e.Message, e.Status)
}

func (c *Client) do(ctx context.Context, method, path, bearer string, body any, purpose string, nonce int64, out any) error {
	data, env, err := c.doSignedResponse(ctx, method, path, bearer, body, purpose, nonce)
	if err != nil {
		return err
	}
	if out != nil {
		if err := json.Unmarshal(env.Body, out); err != nil {
			return fmt.Errorf("decode enroll response: %w", err)
		}
	}
	_ = data
	return nil
}

// doSignedResponse performs the HTTP exchange and returns the verbatim response
// body bytes plus the verified signed envelope.
func (c *Client) doSignedResponse(ctx context.Context, method, path, bearer string, body any, purpose string, nonce int64) ([]byte, signedResponse, error) {
	var zero signedResponse
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, zero, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return nil, zero, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, zero, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return nil, zero, fmt.Errorf("read enroll response: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		var e errorResponse
		if json.Unmarshal(data, &e) != nil || e.Error == "" {
			e.Error = http.StatusText(resp.StatusCode)
		}
		return nil, zero, &HTTPError{Status: resp.StatusCode, Message: e.Error}
	}
	var env signedResponse
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, zero, fmt.Errorf("decode enroll response: %w", err)
	}
	if err := verifyResponseSignature(env.SignerCertPEM, responsePayload(env.Purpose, env.Nonce, env.Body), env.Signature, c.pin, c.roots); err != nil {
		return nil, zero, err
	}
	if env.Purpose != purpose || env.Nonce != nonce {
		return nil, zero, fmt.Errorf("enroll response purpose/nonce mismatch")
	}
	return data, env, nil
}

// VerifyBundle checks that the bundle certificate is for publicKeyPeerID and
// chains to the pinned CA. When pin is set, only the certificate with that
// fingerprint is a trust anchor; other PEMs in ca_files are intermediates.
// The bundle signature must come from an issuing CA that chains to that anchor.
// Returns the parsed CA certificates.
func VerifyBundle(b *Bundle, peerID, pin string) ([]*x509.Certificate, error) {
	certs, err := pki.ParseCertificates([]byte(b.CertPEM))
	if err != nil || len(certs) == 0 {
		return nil, fmt.Errorf("bundle certificate: %v", err)
	}
	got, err := pki.PeerIDFromPublicKey(certs[0].PublicKey)
	if err != nil {
		return nil, err
	}
	if got != peerID {
		return nil, fmt.Errorf("bundle certificate is for key %s, not ours (%s)", got, peerID)
	}
	var caCerts, anchors, extras []*x509.Certificate
	for _, data := range b.CAFiles {
		parsed, err := pki.ParseCertificates([]byte(data))
		if err != nil {
			return nil, fmt.Errorf("bundle ca file: %w", err)
		}
		for _, cert := range parsed {
			caCerts = append(caCerts, cert)
			if pin == "" || CAFingerprint(cert) == pin {
				anchors = append(anchors, cert)
			} else {
				extras = append(extras, cert)
			}
		}
	}
	if len(anchors) == 0 {
		return nil, fmt.Errorf("bundle CA files do not include the pinned CA")
	}
	roots := x509.NewCertPool()
	for _, cert := range anchors {
		roots.AddCert(cert)
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	for _, cert := range extras {
		intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, fmt.Errorf("verify bundle certificate: %w", err)
	}
	if err := verifyBundleSignature(b, anchors); err != nil {
		return nil, err
	}
	return caCerts, nil
}
