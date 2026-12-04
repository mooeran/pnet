// Package enroll implements node enrollment over HTTP. A new node submits a
// CSR, an admin approves it (or a pre-auth key does), and the server returns
// a certificate plus a bootstrap config. Every successful response and the
// bundle itself are signed by the issuing CA; clients trust that signature
// and the CA fingerprint in the join token, not the transport. Renewals prove
// possession of the current private key with a signed request.
package enroll

import (
	"crypto/sha256"
	"encoding/base32"
	"strings"
	"time"
)

const (
	PathEnroll       = "/v1/enroll"
	PathEnrollStatus = "/v1/enroll/" // + request id
	PathRenew        = "/v1/renew"
	PathRenewCheck   = "/v1/renew-check"

	maxRequestBody = 64 << 10
	maxPollWait    = 60 * time.Second
)

type Status string

const (
	StatusPending  Status = "pending"
	StatusApproved Status = "approved"
	StatusRejected Status = "rejected"
)

// EnrollRequest is posted by `pnet join`. The CSR subject CN is the requested
// peername; all other identity fields are decided by the server.
type EnrollRequest struct {
	CSRPEM   string `json:"csr"`
	Hostname string `json:"hostname,omitempty"`
	OS       string `json:"os,omitempty"`
	AuthKey  string `json:"authkey,omitempty"`
	// Nonce is chosen by the client and echoed in every signed enroll and poll
	// response for this attempt, so a captured approval cannot be replayed.
	Nonce int64 `json:"nonce"`
}

type EnrollResponse struct {
	Status    Status  `json:"status"`
	ID        string  `json:"id,omitempty"`
	Code      string  `json:"code,omitempty"`
	PollToken string  `json:"poll_token,omitempty"`
	Message   string  `json:"message,omitempty"`
	Bundle    *Bundle `json:"bundle,omitempty"`
	// ServerPeerName is covered by the response signature so the client can
	// confirm which member node issued it before waiting for approval.
	ServerPeerName string `json:"server_peername,omitempty"`
}

// RenewRequest asks for a new certificate. The node signs it with its current
// private key; there is no TLS client certificate.
type RenewRequest struct {
	CSRPEM         string `json:"csr"`
	CertPEM        string `json:"cert"`
	ServerPeerName string `json:"server_peername"`
	Timestamp      int64  `json:"timestamp"`
	Signature      string `json:"signature"`
}

type RenewResponse struct {
	Bundle   *Bundle `json:"bundle,omitempty"`
	UpToDate bool    `json:"up_to_date,omitempty"`
}

// Bundle is everything a node needs to join the mesh.
type Bundle struct {
	PeerName string    `json:"peername"`
	PeerID   string    `json:"peerid"`
	Groups   []string  `json:"groups,omitempty"`
	NotAfter time.Time `json:"not_after"`
	// CertPEM is the leaf followed by the issuing chain (no root).
	CertPEM string `json:"cert"`
	// CAFiles are the server's ca_files contents, byte-for-byte, so that the
	// CA-derived obfs key matches on both sides.
	CAFiles []string  `json:"ca_files"`
	CRLs    []CRLBlob `json:"crls,omitempty"`
	// ConfigYAML is the bootstrap pnet.yml fragment (enroll only).
	ConfigYAML string `json:"config,omitempty"`
	// ServerPeerName is the enroll server identity used for renewals.
	ServerPeerName string `json:"server_peername,omitempty"`
	// Signature is the issuing CA's signature over the bundle contents.
	Signature string `json:"signature,omitempty"`
	// Rename authorization (transport only; ordinary join/renew leave empty).
	RenameFromPeerName string `json:"rename_from_peername,omitempty"`
	RenameFromSerial   string `json:"rename_from_serial,omitempty"`
}

// CRLBlob carries a CRL with its issuer chain (issuer first) so receivers can
// verify it without already holding intermediate certificates.
type CRLBlob struct {
	CRLPEM         string `json:"crl"`
	IssuerChainPEM string `json:"issuer_chain"`
}

// VerificationCode derives a short code from a peer ID. Both `pnet join` and
// `pnet enroll list` display it so the admin can confirm the request on the
// server is the one shown on the machine being enrolled.
func VerificationCode(peerID string) string {
	sum := sha256.Sum256([]byte(peerID))
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])
	return enc[:4] + "-" + enc[4:8]
}

func normalizeCode(code string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
}
