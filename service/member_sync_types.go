package service

// member_sync_types.go defines the signed objects and stream protocols used by the
// member-summary anti-entropy path.

const (
	ProtoMemberSync     = "/pnet/state-digest/v1"
	ProtoMemberSyncPush = "/pnet/digest-push/v1"
	ProtoRegistryFetch  = "/pnet/registry-fetch/v1"
	ProtoConfigFetch    = "/pnet/config-fetch/v1"
	ProtoCRLFetch       = "/pnet/crl-fetch/v1"
)

// RegistryRecord carries the announced addresses and X25519 public key for a
// single node.
type RegistryRecord struct {
	PeerName  string   `json:"peername"`
	PeerID    string   `json:"peerid"`
	Addrs     []string `json:"addrs"`
	X25519Pub []byte   `json:"x25519_pub"` // 32 bytes; derived from Ed25519 seed
	Timestamp int64    `json:"timestamp"`  // Unix seconds
}

// SignedRegistryRecord wraps a RegistryRecord with the issuer certificate and
// an Ed25519 signature over the JSON-encoded Record bytes.
type SignedRegistryRecord struct {
	Record    RegistryRecord `json:"record"`
	CertPEM   []byte         `json:"cert_pem"`
	Signature []byte         `json:"signature"` // Ed25519 sign(json.Marshal(Record))
}

// ConfigEnvelope carries an ECIES-encrypted config YAML blob for a specific
// target node. Nodes that are not the intended recipient still cache and relay
// the blob so it can be delivered after the target reconnects.
type ConfigEnvelope struct {
	Version        int    `json:"version"`
	TargetPeerName string `json:"target"`
	IssuerPeerName string `json:"issuer"`
	EncryptedBlob  []byte `json:"blob"`      // ECIESEncrypt(targetX25519Pub, yamlBytes)
	Timestamp      int64  `json:"timestamp"` // Unix seconds
	IssuerCertPEM  []byte `json:"issuer_cert"`
	Signature      []byte `json:"signature"` // Ed25519 sign over all other fields serialised as JSON
}

// RegistryDigest is the lightweight anti-entropy summary for a registry item.
type RegistryDigest struct {
	PeerName  string `json:"peername"`
	Timestamp int64  `json:"timestamp"`
	Hash      []byte `json:"hash,omitempty"`
}

// ConfigDigest is the lightweight anti-entropy summary for a config item.
type ConfigDigest struct {
	TargetPeerName string `json:"target"`
	IssuerPeerName string `json:"issuer"`
	Timestamp      int64  `json:"timestamp"`
	Hash           []byte `json:"hash,omitempty"`
}

// MemberSummary is the single anti-entropy payload propagated across the mesh.
// It carries member digests plus the latest config digests currently known for
// those members.
type MemberSummary struct {
	Registry []RegistryDigest `json:"registry,omitempty"`
	Configs  []ConfigDigest   `json:"configs,omitempty"`
	CRLs     []CRLDigest      `json:"crls,omitempty"`
}

// CRLDigest summarises the newest CRL held for one issuer. CRLs are signed by
// the CA itself, so any member may relay them.
type CRLDigest struct {
	Issuer string `json:"issuer"` // pki.CRLIssuerKey
	Number string `json:"number"` // base10 CRL number
	Hash   []byte `json:"hash,omitempty"`
}

// CRLFetchRequest asks a peer for its newest CRL from issuer.
type CRLFetchRequest struct {
	Issuer string `json:"issuer"`
}

// CRLFetchResponse returns the CRL DER plus its issuer chain (issuer first).
type CRLFetchResponse struct {
	Found       bool     `json:"found"`
	CRL         []byte   `json:"crl,omitempty"`
	IssuerChain [][]byte `json:"issuer_chain,omitempty"`
}

// MemberSyncRequest asks a peer for its current member summary.
type MemberSyncRequest struct {
	PeerName string `json:"peername"`
}

// MemberSyncResponse returns the responder's latest member summary.
type MemberSyncResponse struct {
	Snapshot MemberSummary `json:"snapshot"`
}

// MemberSyncPush proactively tells a connected peer about the sender's current
// member summary so the receiver can pull any newer items it is missing.
type MemberSyncPush struct {
	PeerName string        `json:"peername"`
	Snapshot MemberSummary `json:"snapshot"`
}

// RegistryFetchRequest asks a peer for a specific registry record if it has a
// newer version than min_timestamp.
type RegistryFetchRequest struct {
	PeerName     string `json:"peername"`
	MinTimestamp int64  `json:"min_timestamp"`
}

// RegistryFetchResponse returns a registry record when available.
type RegistryFetchResponse struct {
	Found  bool                  `json:"found"`
	Record *SignedRegistryRecord `json:"record,omitempty"`
}

// ConfigFetchRequest asks a peer for a specific config envelope if it has a
// newer version than min_timestamp.
type ConfigFetchRequest struct {
	TargetPeerName string `json:"target"`
	IssuerPeerName string `json:"issuer"`
	MinTimestamp   int64  `json:"min_timestamp"`
}

// ConfigFetchResponse returns a config envelope when available.
type ConfigFetchResponse struct {
	Found    bool            `json:"found"`
	Envelope *ConfigEnvelope `json:"envelope,omitempty"`
}
