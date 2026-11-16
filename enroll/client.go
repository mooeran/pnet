package enroll

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"pnet/pki"
)

const maxResponseBody = 4 << 20

// Client talks to an enroll server. Trust is pinned either to a CA
// fingerprint (first contact) or to the node's ca_files (renewal); in both
// cases the server certificate must carry the expected server peername.
type Client struct {
	base string
	http *http.Client
}

// NewJoinClient trusts only the CA whose fingerprint is in tok.
func NewJoinClient(tok Token) *Client {
	verify := func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		return verifyServerChain(rawCerts, tok.CAFingerprint, nil, tok.ServerPeerName)
	}
	return newClient(tok.Server, verify, nil)
}

// NewRenewClient trusts roots and authenticates with clientCert.
func NewRenewClient(server, serverPeerName string, roots []*x509.Certificate, clientCert func() *tls.Certificate) *Client {
	verify := func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		return verifyServerChain(rawCerts, "", roots, serverPeerName)
	}
	return newClient(server, verify, func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return clientCert(), nil
	})
}

func newClient(server string, verify func([][]byte, [][]*x509.Certificate) error, getClientCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)) *Client {
	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Hostname verification is replaced by the pinned chain + peername
		// check in VerifyPeerCertificate.
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: verify,
		GetClientCertificate:  getClientCert,
	}
	return &Client{
		base: "https://" + server,
		http: &http.Client{
			Timeout: maxPollWait + 30*time.Second,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				TLSClientConfig:     tlsConf,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
	}
}

func verifyServerChain(rawCerts [][]byte, pin string, roots []*x509.Certificate, serverPeerName string) error {
	certs, err := pki.ParseCertificateDERs(rawCerts)
	if err != nil {
		return fmt.Errorf("parse server certificate: %w", err)
	}
	if len(certs) == 0 {
		return fmt.Errorf("server sent no certificate")
	}
	pool := x509.NewCertPool()
	if pin != "" {
		found := false
		for _, cert := range certs {
			if CAFingerprint(cert) == pin {
				pool.AddCert(cert)
				found = true
			}
		}
		if !found {
			return fmt.Errorf("server chain does not contain the CA pinned by the join token")
		}
	} else {
		for _, root := range roots {
			pool.AddCert(root)
		}
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         pool,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("verify server certificate: %w", err)
	}
	if got := pki.ExtractIdentity(certs[0]).PeerName; got != serverPeerName {
		return fmt.Errorf("server peername %q != expected %q", got, serverPeerName)
	}
	return nil
}

func (c *Client) Enroll(ctx context.Context, req EnrollRequest) (*EnrollResponse, error) {
	var resp EnrollResponse
	if err := c.do(ctx, http.MethodPost, PathEnroll, "", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) Poll(ctx context.Context, id, pollToken string, wait time.Duration) (*EnrollResponse, error) {
	path := PathEnrollStatus + url.PathEscape(id) + "?wait=" + url.QueryEscape(wait.String())
	var resp EnrollResponse
	if err := c.do(ctx, http.MethodGet, path, pollToken, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) Renew(ctx context.Context, csrPEM []byte) (*Bundle, error) {
	var resp RenewResponse
	if err := c.do(ctx, http.MethodPost, PathRenew, "", RenewRequest{CSRPEM: string(csrPEM)}, &resp); err != nil {
		return nil, err
	}
	if resp.Bundle == nil {
		return nil, fmt.Errorf("renew response has no bundle")
	}
	return resp.Bundle, nil
}

// HTTPError is a non-2xx answer from the server.
type HTTPError struct {
	Status  int
	Message string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("enroll server: %s (HTTP %d)", e.Message, e.Status)
}

func (c *Client) do(ctx context.Context, method, path, bearer string, body, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return fmt.Errorf("read enroll response: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		var e errorResponse
		if json.Unmarshal(data, &e) != nil || e.Error == "" {
			e.Error = http.StatusText(resp.StatusCode)
		}
		return &HTTPError{Status: resp.StatusCode, Message: e.Error}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode enroll response: %w", err)
	}
	return nil
}

// VerifyBundle checks that the bundle certificate is for publicKeyPeerID and
// chains to the bundled CA files; when pin is set, one CA must match it.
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
	roots := x509.NewCertPool()
	var caCerts []*x509.Certificate
	pinned := pin == ""
	for _, data := range b.CAFiles {
		parsed, err := pki.ParseCertificates([]byte(data))
		if err != nil {
			return nil, fmt.Errorf("bundle ca file: %w", err)
		}
		for _, cert := range parsed {
			roots.AddCert(cert)
			caCerts = append(caCerts, cert)
			if CAFingerprint(cert) == pin {
				pinned = true
			}
		}
	}
	if !pinned {
		return nil, fmt.Errorf("bundle CA files do not include the pinned CA")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, fmt.Errorf("verify bundle certificate: %w", err)
	}
	return caCerts, nil
}
