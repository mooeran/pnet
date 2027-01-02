package webui

import "time"

type DirectionCounts struct {
	Inbound  int `json:"inbound"`
	Outbound int `json:"outbound"`
	Unknown  int `json:"unknown"`
}

type ConnectionStreamClasses struct {
	Tunnel      DirectionCounts `json:"tunnel"`
	VPN         DirectionCounts `json:"vpn"`
	Control     DirectionCounts `json:"control"`
	Diagnostics DirectionCounts `json:"diagnostics"`
	Other       DirectionCounts `json:"other"`
	Negotiating DirectionCounts `json:"negotiating"`
	Incomplete  bool            `json:"incomplete,omitempty"`
}

type ConnectionBusiness struct {
	Tunnel       DirectionCounts `json:"tunnel"`
	VPN          DirectionCounts `json:"vpn"`
	LastOutbound time.Time       `json:"last_outbound,omitzero"`
	LastSuccess  time.Time       `json:"last_success,omitzero"`
}

type PathCandidateEvidence struct {
	Source    string `json:"source"`
	Addr      string `json:"addr"`
	Transport string `json:"transport"`
	Note      string `json:"note,omitempty"`
}

type PathEventEvidence struct {
	Kind      string    `json:"kind"`
	At        time.Time `json:"at"`
	Transport string    `json:"transport,omitempty"`
	Addr      string    `json:"addr,omitempty"`
	Result    string    `json:"result,omitempty"`
	ConnRef   string    `json:"conn_ref,omitempty"`
	ElapsedMS int64     `json:"elapsed_ms,omitempty"`
	Attempt   int       `json:"attempt,omitempty"`
	Round     uint64    `json:"round,omitempty"`
}

type PathInfo struct {
	DCUtRHistory string                  `json:"dcutr_history"`
	DialHistory  string                  `json:"dial_history"`
	Candidates   []PathCandidateEvidence `json:"candidates"`
	Events       []PathEventEvidence     `json:"events"`
	Truncated    bool                    `json:"truncated,omitempty"`
}

type ConnectionSide struct {
	PeerName       string    `json:"peername"`
	PeerID         string    `json:"peerid,omitempty"`
	CollectedAt    time.Time `json:"collected_at,omitzero"`
	Status         string    `json:"status"`
	PathInfo       *PathInfo `json:"path_info,omitempty"`
	PathInfoStatus string    `json:"path_info_status,omitempty"`
}

type ConnectionComparisonRow struct {
	Observer *PeerConnection `json:"observer,omitempty"`
	Target   *PeerConnection `json:"target,omitempty"`
	Status   string          `json:"status"`
	Note     string          `json:"note,omitempty"`
}

type NodeConnectionPairResponse struct {
	Observer      ConnectionSide            `json:"observer"`
	Target        ConnectionSide            `json:"target"`
	Rows          []ConnectionComparisonRow `json:"rows"`
	SampleDeltaMS *int64                    `json:"sample_delta_ms,omitempty"`
}
