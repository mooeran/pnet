// Package enroll implements node enrollment: a new node submits a CSR to the
// enroll server over a CA-pinned TLS channel, an admin approves it (or a
// pre-auth key does), and the server returns a signed certificate plus a
// bootstrap config. Enrolled nodes renew over the same channel using their
// current certificate as TLS client auth.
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
}

type EnrollResponse struct {
	Status    Status  `json:"status"`
	ID        string  `json:"id,omitempty"`
	Code      string  `json:"code,omitempty"`
	PollToken string  `json:"poll_token,omitempty"`
	Message   string  `json:"message,omitempty"`
	Bundle    *Bundle `json:"bundle,omitempty"`
}

type RenewRequest struct {
	CSRPEM string `json:"csr"`
}

type RenewResponse struct {
	Bundle *Bundle `json:"bundle"`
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
