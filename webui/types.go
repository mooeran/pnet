package webui

import (
	"context"
	"errors"
	"time"

	"pnet/enroll"
)

var (
	ErrDisabled    = errors.New("feature disabled")
	ErrInvalidName = errors.New("invalid config name")
	ErrReadOnly    = errors.New("config is read-only")
	ErrForbidden   = errors.New("permission denied")
	ErrNotFound    = errors.New("not found")
	ErrConflict    = errors.New("conflict")
	ErrSymlink     = errors.New("symlinks are not allowed")
)

// Backend supplies runtime state and administrative mutations to the Web UI.
type Backend interface {
	Overview() OverviewResponse
	Nodes() []NodeItem
	NodeConnections(ctx context.Context, peerName string) (NodeConnectionsResponse, error)
	PingNode(ctx context.Context, peerName string) (time.Duration, error)
	UpdateNodeGroups(peerName string, groups []string) (*enroll.NodeRecord, error)
	RenameNodePeer(old, new string) (*enroll.NodeRecord, error)
	SetNodeDisplayName(peerName, displayName string) (string, error)

	EnrollState() EnrollStateResponse
	ApproveEnroll(ref string, groups []string, force bool) (*enroll.NodeRecord, error)
	RejectEnroll(ref, reason string) error
	RevokeNode(peerName string) (*enroll.NodeRecord, error)
	CreateAuthKey(groups []string, reusable bool, ttl time.Duration, description string) (AuthKeyCreateResponse, error)
	DeleteAuthKey(id string) error

	ListConfigs() (ConfigListResponse, error)
	ReadConfig(scope, name string) (ConfigFileResponse, error)
	WriteConfig(ctx context.Context, scope, name, content string) (ConfigWriteResponse, error)
	DeleteConfig(ctx context.Context, scope, name string) error
	ApplyGroupConfig(ctx context.Context, groupName string, dryRun bool) (ApplyGroupResponse, error)
}

type AuthStatusResponse struct {
	Authenticated bool     `json:"authenticated"`
	AuthModes     []string `json:"auth_modes"`
}

type Capabilities struct {
	HasEnroll      bool `json:"has_enroll"`
	HasConfigAdmin bool `json:"has_config_admin"`
	HasConfigDir   bool `json:"has_config_dir"`
}

type EnrollServerSettings struct {
	Enabled       bool     `json:"enabled"`
	Listen        string   `json:"listen,omitempty"`
	PublicAddr    string   `json:"public_addr,omitempty"`
	PublicTLS     bool     `json:"public_tls,omitempty"`
	CACertFile    string   `json:"ca_cert_file,omitempty"`
	CertDays      int      `json:"cert_days,omitempty"`
	PendingTTL    string   `json:"pending_ttl,omitempty"`
	DefaultGroups []string `json:"default_groups,omitempty"`
}

type P2PSettings struct {
	ListenAddrs      []string                  `json:"listen_addrs,omitempty"`
	ExternalAddrs    []string                  `json:"external_addrs,omitempty"`
	ObfsEnabled      bool                      `json:"obfs_enabled"`
	ObfsKeySet       bool                      `json:"obfs_key_set"`
	StreamsPerPeer   int64                     `json:"streams_per_peer"`
	RelayEnabled     bool                      `json:"relay_enabled"`
	RelayMaxCircuits int                       `json:"relay_max_circuits,omitempty"`
	ConfigDir        string                    `json:"config_dir,omitempty"`
	PathOptimization *PathOptimizationSettings `json:"path_optimization,omitempty"`
}

type WebUISettings struct {
	Listen     string   `json:"listen"`
	SessionTTL string   `json:"session_ttl"`
	AuthModes  []string `json:"auth_modes"`
}

type SettingsSummary struct {
	EnrollServer EnrollServerSettings `json:"enroll_server"`
	P2P          P2PSettings          `json:"p2p"`
	WebUI        WebUISettings        `json:"web_ui"`
}

type OverviewResponse struct {
	PeerName     string          `json:"peername"`
	PeerID       string          `json:"peerid"`
	Groups       []string        `json:"groups"`
	Roles        []string        `json:"roles"`
	Capabilities Capabilities    `json:"capabilities"`
	CRLNumber    int64           `json:"crl_number"`
	Settings     SettingsSummary `json:"settings"`
}

type NodeConn struct {
	RemoteAddr string `json:"remote_addr"`
	LocalAddr  string `json:"local_addr,omitempty"`
	Direction  string `json:"direction,omitempty"`
	Transport  string `json:"transport,omitempty"`
	Security   string `json:"security,omitempty"`
	Muxer      string `json:"muxer,omitempty"`
}

type PeerConnection struct {
	NodeConn
	PeerName      string                   `json:"peername,omitempty"`
	PeerID        string                   `json:"peerid"`
	OpenedAt      time.Time                `json:"opened_at,omitzero"`
	Streams       int                      `json:"streams"`
	ConnRef       string                   `json:"conn_ref,omitempty"`
	PairKey       string                   `json:"pair_key,omitempty"`
	PairStatus    string                   `json:"pair_status,omitempty"`
	Limited       *bool                    `json:"limited,omitempty"`
	LocalLayer    string                   `json:"local_layer,omitempty"`
	RemoteLayer   string                   `json:"remote_layer,omitempty"`
	DCUtRTrigger  string                   `json:"dcutr_trigger,omitempty"`
	DiagObserved  *bool                    `json:"diag_observed,omitempty"`
	Managed       *bool                    `json:"managed,omitempty"`
	StreamClasses *ConnectionStreamClasses `json:"stream_classes,omitempty"`
	Business      *ConnectionBusiness      `json:"business,omitempty"`
}

type NodeConnectionsResponse struct {
	PeerName    string           `json:"peername"`
	PeerID      string           `json:"peerid"`
	CollectedAt time.Time        `json:"collected_at"`
	Connections []PeerConnection `json:"connections"`
}

type NodeItem struct {
	PeerName     string     `json:"peername"`
	DisplayName  string     `json:"display_name,omitempty"`
	PeerID       string     `json:"peerid"`
	Version      string     `json:"version,omitempty"`
	Status       string     `json:"status"` // online | offline | revoked
	StatusSince  *time.Time `json:"status_since,omitempty"`
	PendingRenew bool       `json:"pending_renew,omitempty"`
	IsLocal      bool       `json:"is_local"`
	Groups       []string   `json:"groups"`
	Roles        []string   `json:"roles,omitempty"`
	Hostname     string     `json:"hostname,omitempty"`
	OS           string     `json:"os,omitempty"`
	ConnSummary  string     `json:"conn_summary"`
	Transport    string     `json:"transport,omitempty"` // local | direct | relay | ""
	RemoteAddrs  []string   `json:"remote_addrs,omitempty"`
	Conns        []NodeConn `json:"conns,omitempty"`
	Serial       string     `json:"serial,omitempty"`
	NotAfter     *time.Time `json:"not_after,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	Enrolled     bool       `json:"enrolled"`
	HasConfig    bool       `json:"has_config"`
	RegExpires   *time.Time `json:"reg_expires_at,omitempty"`
}

type NodesResponse struct {
	Nodes []NodeItem `json:"nodes"`
}

type PingResponse struct {
	PeerName string  `json:"peername"`
	RTTMs    float64 `json:"rtt_ms"`
}

type NodeDisplayNameResponse struct {
	PeerName    string `json:"peername"`
	DisplayName string `json:"display_name"`
}

type EnrollStateResponse struct {
	Enabled       bool                  `json:"enabled"`
	Pending       []enroll.PendingView  `json:"pending,omitempty"`
	AuthKeys      []enroll.AuthKey      `json:"authkeys,omitempty"`
	Revoked       []enroll.RevokedEntry `json:"revoked,omitempty"`
	CRLNumber     int64                 `json:"crl_number,omitempty"`
	JoinToken     string                `json:"join_token,omitempty"`
	PublicAddr    string                `json:"public_addr,omitempty"`
	PublicTLS     bool                  `json:"public_tls,omitempty"`
	DefaultGroups []string              `json:"default_groups,omitempty"`
}

type AuthKeyCreateResponse struct {
	Key   string         `json:"key"`
	Token string         `json:"token"`
	Info  enroll.AuthKey `json:"info"`
}

type ConfigListItem struct {
	Name    string    `json:"name"`
	Label   string    `json:"label"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

type ConfigListResponse struct {
	HasConfigDir   bool             `json:"has_config_dir"`
	HasConfigAdmin bool             `json:"has_config_admin"`
	HasACL         bool             `json:"has_acl"`
	Nodes          []ConfigListItem `json:"nodes"`
	Groups         []ConfigListItem `json:"groups"`
	HasControl     bool             `json:"has_control"`
	ControlName    string           `json:"control_name,omitempty"`
}

type ConfigFileResponse struct {
	Scope     string `json:"scope"`
	Name      string `json:"name"`
	PathLabel string `json:"path_label"`
	ReadOnly  bool   `json:"readonly"`
	Content   string `json:"content"`
}

type ConfigValidateResponse struct {
	Valid bool   `json:"valid"`
	Error string `json:"error,omitempty"`
}

type ConfigWriteResponse struct {
	Saved     bool   `json:"saved"`
	Pushed    bool   `json:"pushed"`
	PushError string `json:"push_error,omitempty"`
}

type ApplyGroupResponse struct {
	Group   string            `json:"group"`
	DryRun  bool              `json:"dry_run"`
	Targets []string          `json:"targets"`
	Applied []string          `json:"applied"`
	Errors  map[string]string `json:"errors,omitempty"`
}
