package config

import (
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"strings"

	ma "github.com/multiformats/go-multiaddr"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

type Config struct {
	P2P            P2PConfig            `yaml:"p2p"`
	Resources      []ResourceConfig     `yaml:"resources,omitempty"`
	Ftun           []FtunConfig         `yaml:"ftun,omitempty"`
	Socks5         SocksProxyConfig     `yaml:"socks5,omitempty"`
	Http           HttpProxyConfig      `yaml:"http_proxy,omitempty"`
	Reverse        ReverseProxyConfig   `yaml:"reverse_proxy,omitempty"`
	Sni            SniProxyConfig       `yaml:"sni_proxy,omitempty"`
	SshService     SshServiceConfig     `yaml:"ssh_service,omitempty"`
	HttpTun        HttpTunConfig        `yaml:"httptun,omitempty"`
	VirtualNetwork VirtualNetworkConfig `yaml:"virtual_network,omitempty"`
	Vpn            VpnConfig            `yaml:"vpn,omitempty"`
	Enroll         EnrollConfig         `yaml:"enroll,omitempty"`
	EnrollServer   EnrollServerConfig   `yaml:"enroll_server,omitempty"`
	WebUI          WebUIConfig          `yaml:"web_ui,omitempty"`
	Log            LogConfig            `yaml:"log,omitempty"`
}

const (
	DefaultVirtualNetworkBufferSize = 512 * 1024
	MaxVirtualNetworkBufferSize     = 4 * 1024 * 1024
)

// VirtualNetworkConfig configures the bounded in-process pipes used by @name
// listeners. The limit applies independently to each connection direction.
type VirtualNetworkConfig struct {
	BufferSize int `yaml:"buffer_size,omitempty"`
}

func (c VirtualNetworkConfig) BufferSizeValue() int {
	if c.BufferSize > 0 {
		return c.BufferSize
	}
	return DefaultVirtualNetworkBufferSize
}

// HttpTunConfig configures TCP-over-HTTP tunnel service.
type HttpTunConfig struct {
	Enabled bool                 `yaml:"enabled"`
	Server  HttpTunServerConfig  `yaml:"server,omitempty"`
	Clients []HttpTunClientEntry `yaml:"clients,omitempty"`
}

type HttpTunSessionStats struct {
	Enabled  bool   `yaml:"enabled,omitempty"`
	Interval string `yaml:"interval,omitempty"`
}

// HttpTunServerConfig defines httptun server listener and security settings.
type HttpTunServerConfig struct {
	Enabled bool `yaml:"enabled"`

	Listen     string `yaml:"listen,omitempty"`
	TunnelPath string `yaml:"tunnel_path,omitempty"`
	ProxyPass  string `yaml:"proxypass,omitempty"`
	AuthToken  string `yaml:"auth_token,omitempty"`

	AllowTargets []string `yaml:"allow_targets,omitempty"`
	// SessionIdleTimeout defaults to 180s, without DATA.
	SessionIdleTimeout string `yaml:"session_idle_timeout,omitempty"`
	MaxFrameSize       int    `yaml:"max_frame_size,omitempty"`
	MaxSessions        int    `yaml:"max_sessions,omitempty"`
	DialTimeout        string `yaml:"dial_timeout,omitempty"`    // Default: 8s.
	UploadTimeout      string `yaml:"upload_timeout,omitempty"`  // Default: 20s.
	RotateInterval     string `yaml:"rotate_interval,omitempty"` // Default: 75s.
	MaxUploadSize      int    `yaml:"max_upload_size,omitempty"` // Default: 1 MiB.

	SessionStats HttpTunSessionStats `yaml:"session_stats,omitempty"`
}

// HttpTunClientEntry defines one local client tunnel.
type HttpTunClientEntry struct {
	Name string `yaml:"name,omitempty"`

	Listen     string `yaml:"listen,omitempty"`
	ServerURL  string `yaml:"server_url,omitempty"`
	TunnelPath string `yaml:"tunnel_path,omitempty"`
	Target     string `yaml:"target,omitempty"`
	AuthToken  string `yaml:"auth_token,omitempty"`

	// Socks5Proxy routes the connection to ServerURL through an upstream SOCKS5
	// proxy. Accepts "host:port" or "socks5://[user:pass@]host:port".
	Socks5Proxy  string   `yaml:"socks5_proxy,omitempty"`
	EdgePrefer   bool     `yaml:"edge_prefer,omitempty"`
	EdgeIPs      []string `yaml:"edge_ips,omitempty"`
	EdgeFeedback string   `yaml:"edge_feedback,omitempty"`
	// EnableHTTP3 enables HTTP/3 with HTTP/2 or HTTP/1.1 fallback. It defaults
	// to true when omitted.
	EnableHTTP3       *bool  `yaml:"enable_http3,omitempty"`
	ConnectionSharing string `yaml:"connection_sharing,omitempty"`

	MaxFrameSize   int    `yaml:"max_frame_size,omitempty"`
	DialTimeout    string `yaml:"dial_timeout,omitempty"`    // Default: 8s.
	RequestTimeout string `yaml:"request_timeout,omitempty"` // Short requests only.
	MaxUploadSize  int    `yaml:"max_upload_size,omitempty"` // Default: 1 MiB.

	SessionStats HttpTunSessionStats `yaml:"session_stats,omitempty"`
}

func (c HttpTunClientEntry) EffectiveConnectionSharing() string {
	if c.ConnectionSharing == "" {
		return "session"
	}
	return c.ConnectionSharing
}

func (c HttpTunClientEntry) HTTP3Enabled() bool {
	return c.EnableHTTP3 == nil || *c.EnableHTTP3
}

// VpnConfig configures system-level TUN VPN over libp2p (/pnet/vpn/1.0.0).
type VpnConfig struct {
	Enabled bool   `yaml:"enabled"`
	Role    string `yaml:"role,omitempty"` // client | gateway
	// Interface is the TUN device name (e.g. pnet0 on Linux, utun on macOS).
	Interface string `yaml:"interface,omitempty"`
	MTU       int    `yaml:"mtu,omitempty"`
	// Address is this node's VPN address (client: /32 typical; gateway: gateway IP).
	Address string `yaml:"address,omitempty"`
	// Network is the VPN subnet CIDR on the gateway (e.g. 10.88.0.0/24).
	Network string `yaml:"network,omitempty"`
	// GatewayPeerName is the peername of the VPN gateway (client role).
	GatewayPeerName string `yaml:"gateway_peername,omitempty"`
	// Routes are split-tunnel prefixes installed into the OS (client role).
	Routes []string `yaml:"routes,omitempty"`
	// ExcludeRoutes are extra CIDRs kept off the TUN (in addition to auto P2P excludes).
	ExcludeRoutes []string `yaml:"exclude_routes,omitempty"`
	// AutoExcludeP2P installs host routes for boot/gateway/peer IPs via the original default gateway.
	// Defaults to true when omitted.
	AutoExcludeP2P *bool `yaml:"auto_exclude_p2p,omitempty"`
	// AllowDefaultRoute permits installing 0.0.0.0/0 or ::/0 (requires policy_routing on Linux).
	AllowDefaultRoute bool `yaml:"allow_default_route,omitempty"`
	// PolicyRouting enables fwmark + separate routing table so libp2p bypasses the TUN default path.
	// Defaults to true when allow_default_route is set.
	PolicyRouting *bool `yaml:"policy_routing,omitempty"`
	// P2pFwMark is the socket/mark bit used for policy routing (Linux, default 0x504e54).
	P2pFwMark uint32 `yaml:"p2p_fwmark,omitempty"`
	// RoutingTable is the Linux routing table ID for marked P2P traffic (default 2022).
	RoutingTable int `yaml:"routing_table,omitempty"`
	// IptablesP2pMark marks outbound TCP/UDP (for QUIC) before routing; default on when policy_routing is on.
	IptablesP2pMark *bool `yaml:"iptables_p2p_mark,omitempty"`
	// RegistryExcludeRefresh updates exclude /32 routes when the member registry changes.
	// Defaults to true when auto_exclude_p2p is enabled.
	RegistryExcludeRefresh *bool `yaml:"registry_exclude_refresh,omitempty"`
	// NAT enables MASQUERADE on the gateway (gateway role, Linux).
	NAT bool `yaml:"nat,omitempty"`
	// AllowedPeerNames restricts VPN clients on the gateway; empty allows all verified peers.
	AllowedPeerNames []string `yaml:"allowed_peernames,omitempty"`
}

func (v VpnConfig) AutoExcludeP2PEnabled() bool {
	return v.AutoExcludeP2P == nil || *v.AutoExcludeP2P
}

func (v VpnConfig) PolicyRoutingEnabled() bool {
	if v.PolicyRouting != nil {
		return *v.PolicyRouting
	}
	return v.AllowDefaultRoute
}

func (v VpnConfig) IptablesP2pMarkEnabled() bool {
	if v.IptablesP2pMark != nil {
		return *v.IptablesP2pMark
	}
	return v.PolicyRoutingEnabled()
}

func (v VpnConfig) RegistryExcludeRefreshEnabled() bool {
	if v.RegistryExcludeRefresh != nil {
		return *v.RegistryExcludeRefresh
	}
	return v.AutoExcludeP2PEnabled()
}

// LogConfig controls file-based logging.
type LogConfig struct {
	// File is the path to the log file.  Empty means stdout only.
	File string `yaml:"file,omitempty"`
	// Level sets the minimum log level: trace, debug, info, warn, error.
	// Defaults to "info" when empty.
	Level string `yaml:"level,omitempty"`
	// MaxSizeMB is the maximum size of a single log file in megabytes before
	// it is rotated.  Defaults to 100.
	MaxSizeMB int `yaml:"max_size_mb,omitempty"`
	// MaxBackups is the number of old log files to keep.  Defaults to 7.
	MaxBackups int `yaml:"max_backups,omitempty"`
	// MaxAgeDays is the maximum number of days to keep old log files.
	// Defaults to 30.
	MaxAgeDays int `yaml:"max_age_days,omitempty"`
	// Compress enables gzip compression of rotated log files.
	Compress bool `yaml:"compress,omitempty"`
}

type P2PConfig struct {
	// BootAddrs is the list of upstream nodes to register with and resolve through.
	// Each entry must be a full libp2p multiaddr including /p2p/<peerID>.
	// An empty list means this node is a root (no upstream); it will still serve
	// register/resolve/config requests to peers that list it as their boot_addr.
	BootAddrs []string `yaml:"boot_addrs,omitempty"`
	// ConfigSyncPeer is the peername of the trusted config-admin peer whose
	// gossip ConfigEnvelopes this node should accept and apply.  If empty,
	// no gossip-delivered config is applied.
	ConfigSyncPeer string   `yaml:"config_sync_peer,omitempty"`
	CAFiles        []string `yaml:"ca_files"`
	NodeCertFile   string   `yaml:"node_cert_file"`
	NodeKeyFile    string   `yaml:"node_key_file"`
	ListenAddrs    []string `yaml:"listen_addrs"`
	// ExternalAddrs declares this node's externally reachable addresses.
	// Useful when the node is behind a NAT/port-mapping and the OS-visible
	// listen address differs from the address peers should dial.
	// Each entry must be a valid multiaddr, e.g. /ip4/192.0.2.1/tcp/4101.
	ExternalAddrs  []string `yaml:"external_addrs,omitempty"`
	RelayPeerNames []string `yaml:"relay_peernames,omitempty"`

	Policy                PolicyConfig       `yaml:"policy,omitempty"`
	ACL                   *ACLConfig         `yaml:"acl,omitempty"`
	RelayService          RelayServiceConfig `yaml:"relay_service,omitempty"`
	ConnectionDiagnostics *bool              `yaml:"connection_diagnostics,omitempty"`
	PathOptimization      PathOptimization   `yaml:"path_optimization,omitempty"`
	// ConfigDir is the directory where per-peername config files are stored.
	// When a peer requests config, this node looks for <ConfigDir>/<peername>.yml
	// and distributes the resources/proxy settings merged with the global policy.
	ConfigDir string `yaml:"config_dir,omitempty"`
	// CRLCacheDir persists CRLs learned via member-sync so revocations survive
	// restarts. Defaults to <dir of node_cert_file>/crl-cache.
	CRLCacheDir string `yaml:"crl_cache_dir,omitempty"`
	// ResolveProxyUpstream controls whether this node will proxy resolve requests
	// to its own boot_addrs when the requested peername is not found locally.
	// Disabled by default; only enable on intermediate nodes that bridge
	// isolated registry segments.
	ResolveProxyUpstream bool `yaml:"resolve_proxy_upstream,omitempty"`
	// Obfs controls traffic obfuscation for TCP/WS connections.
	// Nil means enabled by default.
	// When enabled, traffic is wrapped with ChaCha20-Poly1305 AEAD and random
	// per-frame padding BEFORE the biztls layer, hiding libp2p protocol
	// negotiation strings and TLS fingerprints from DPI.
	Obfs *bool `yaml:"obfs,omitempty"`
	// ObfsKey is an optional global pre-shared obfuscation key encoded as 64 hex
	// characters (32 bytes). When set, it is preferred over CA-derived fallback.
	ObfsKey string `yaml:"obfs_key,omitempty"`
	// StreamsPerPeer is the target concurrent stream budget per peer for pnet
	// protocols.
	// It drives pnet's per-peer resource limits and also raises the QUIC
	// transport's incoming stream cap so QUIC doesn't become the narrower limit.
	// Defaults to 1024.
	StreamsPerPeer int64 `yaml:"streams_per_peer,omitempty"`
	// SystemStreams optionally sets the target concurrent stream budget per
	// direction for the whole libp2p host. Zero keeps libp2p's auto-scaled
	// default. The total stream budget is twice this value.
	SystemStreams int64 `yaml:"system_streams,omitempty"`
	// Tunnel idle connections use the normal timeout until concurrent streams
	// cross the pressure thresholds, then switch to shorter timeouts.
	TunnelIdleTimeout         string  `yaml:"tunnel_idle_timeout,omitempty"`
	TunnelIdlePressureTimeout string  `yaml:"tunnel_idle_pressure_timeout,omitempty"`
	TunnelIdleCriticalTimeout string  `yaml:"tunnel_idle_critical_timeout,omitempty"`
	TunnelIdlePressureRatio   float64 `yaml:"tunnel_idle_pressure_ratio,omitempty"`
	TunnelIdleCriticalRatio   float64 `yaml:"tunnel_idle_critical_ratio,omitempty"`
}

func (c P2PConfig) ObfsEnabled() bool {
	return c.Obfs == nil || *c.Obfs
}

func (c P2PConfig) StreamsPerPeerValue() int64 {
	if c.StreamsPerPeer > 0 {
		return c.StreamsPerPeer
	}
	return 1024
}

func (c P2PConfig) StreamsPerPeerInt() int {
	value := c.StreamsPerPeerValue()
	if value > math.MaxInt {
		return math.MaxInt
	}
	return int(value)
}

func (c P2PConfig) SystemStreamsInt() int {
	if c.SystemStreams > math.MaxInt {
		return math.MaxInt
	}
	return int(c.SystemStreams)
}

type PolicyConfig struct {
	DeniedPeerNames []string `yaml:"denied_peernames,omitempty"`
	DeniedGroups    []string `yaml:"denied_groups,omitempty"`
	CRLFiles        []string `yaml:"crl_files,omitempty"`
}

// RelayServiceConfig controls the relay service behavior.
// When Enabled is true the node acts as a relay. Default resource limits
// are intentionally very permissive ("do not become a bottleneck").
type RelayServiceConfig struct {
	Enabled         bool   `yaml:"enabled"`
	ReservationTTL  string `yaml:"reservation_ttl,omitempty"`          // default "24h"
	MaxReservations int    `yaml:"max_reservations,omitempty"`         // default 1024
	MaxCircuits     int    `yaml:"max_circuits,omitempty"`             // default 512
	MaxReservPerIP  int    `yaml:"max_reservations_per_ip,omitempty"`  // default 64
	MaxReservPerASN int    `yaml:"max_reservations_per_asn,omitempty"` // default 256
	BufferSize      int    `yaml:"buffer_size,omitempty"`              // default 32768
	DurationLimit   string `yaml:"duration_limit,omitempty"`           // default "240h"
	DataLimitMiB    int64  `yaml:"data_limit_mib,omitempty"`           // default 102400 (100 GiB)
}

// ResourceConfig describes a named resource exposed by this node.
type ResourceConfig struct {
	Name             string   `yaml:"name"`
	Type             string   `yaml:"type"` // tcp | unix | virt
	Target           string   `yaml:"target"`
	AllowedPeerNames []string `yaml:"allowed_peernames,omitempty"`
	AllowedGroups    []string `yaml:"allowed_groups,omitempty"`
	DenyPeerNames    []string `yaml:"deny_peernames,omitempty"`
	DenyGroups       []string `yaml:"deny_groups,omitempty"`
}

// FtunConfig describes a local port-forward tunnel entry.
// Target syntax: "$peer_name/resource_name" for p2p tunnel,
// or a plain "host:port" for direct TCP or UDP forward.
// UDP listeners use the "udp://host:port" listen form and require a host:port
// target. Reach a remote UDP service by setting socks5_proxy to a pnet SOCKS5
// resource; the stream tunnel itself does not carry UDP resources.
type FtunConfig struct {
	Listen string `yaml:"listen"` // e.g. "127.0.0.1:15432" or "udp://127.0.0.1:5353"
	Target string `yaml:"target"` // e.g. "$corp-db/mysql-prod" or "10.0.0.1:5432"
	// Socks5Proxy is an optional upstream SOCKS5 proxy used when Target is a
	// plain host:port address.  Three address formats are supported:
	//   "host:port"               — plain TCP SOCKS5 proxy
	//   "@name"                   — virtual in-process SOCKS5 proxy
	//   "$peer_name/resource_name"— P2P tunnel used as SOCKS5 proxy
	Socks5Proxy string `yaml:"socks5_proxy,omitempty"`
}

// SocksProxyConfig configures the built-in SOCKS5 proxy.
// CONNECT requests for hosts ending with ".pnet" are routed through the p2p
// tunnel. Other CONNECT and non-pnet UDP targets are dialled directly unless
// Upstream is set, in which case they are relayed through that SOCKS5 server.
// UDP .pnet targets are not supported. Username and Password are the RFC 1929
// credential for clients of this listener. Leave both empty to accept only the
// no-authentication method. UpstreamUsername and UpstreamPassword are the
// credential for the upstream server.
type SocksProxyConfig struct {
	Enabled          bool                  `yaml:"enabled"`
	Listeners        []SocksListenerConfig `yaml:"listeners,omitempty"`
	Listen           string                `yaml:"listen,omitempty"` // default "127.0.0.1:1080"
	Username         string                `yaml:"username,omitempty"`
	Password         string                `yaml:"password,omitempty"`
	Upstream         string                `yaml:"upstream,omitempty"` // host:port, @name, unix path, or $peer/resource
	UpstreamUsername string                `yaml:"upstream_username,omitempty"`
	UpstreamPassword string                `yaml:"upstream_password,omitempty"`
}

// SocksListenerConfig is one independent ingress in multi-listener mode.
type SocksListenerConfig struct {
	Listen           string `yaml:"listen"`
	Username         string `yaml:"username,omitempty"`
	Password         string `yaml:"password,omitempty"`
	Upstream         string `yaml:"upstream,omitempty"`
	UpstreamUsername string `yaml:"upstream_username,omitempty"`
	UpstreamPassword string `yaml:"upstream_password,omitempty"`
}

func (l SocksListenerConfig) ProxyConfig() SocksProxyConfig {
	return SocksProxyConfig{Enabled: true, Listen: l.Listen, Username: l.Username, Password: l.Password,
		Upstream: l.Upstream, UpstreamUsername: l.UpstreamUsername, UpstreamPassword: l.UpstreamPassword}
}

// Validate checks the SOCKS5 listener credential, upstream address, and
// upstream credential.
func (c SocksProxyConfig) Validate() error {
	if c.Listeners != nil {
		if len(c.Listeners) == 0 {
			return fmt.Errorf("socks5.listeners must not be empty")
		}
		if c.Listen != "" || c.Username != "" || c.Password != "" || c.Upstream != "" || c.UpstreamUsername != "" || c.UpstreamPassword != "" {
			return fmt.Errorf("socks5.listeners cannot be combined with top-level listener settings")
		}
		seen := make(map[string]bool)
		for i, l := range c.Listeners {
			if l.Listen == "" || strings.TrimSpace(l.Listen) != l.Listen || seen[l.Listen] {
				return fmt.Errorf("socks5.listeners[%d].listen must be non-empty, trimmed and unique", i)
			}
			seen[l.Listen] = true
			if err := l.ProxyConfig().Validate(); err != nil {
				return fmt.Errorf("socks5.listeners[%d]: %w", i, err)
			}
		}
		return nil
	}
	if err := validateSOCKS5UserPass("socks5.username", "socks5.password", c.Username, c.Password); err != nil {
		return err
	}
	if err := validateSOCKS5Upstream(c.Upstream); err != nil {
		return err
	}
	if c.Upstream == "" && (c.UpstreamUsername != "" || c.UpstreamPassword != "") {
		return fmt.Errorf("socks5.upstream_username requires socks5.upstream")
	}
	if c.Upstream != "" {
		if err := validateSOCKS5UserPass("socks5.upstream_username", "socks5.upstream_password", c.UpstreamUsername, c.UpstreamPassword); err != nil {
			return err
		}
	}
	return nil
}

func validateSOCKS5UserPass(userField, passField, user, pass string) error {
	if user == "" && pass == "" {
		return nil
	}
	if user == "" || pass == "" {
		return fmt.Errorf("%s and %s must both be set", userField, passField)
	}
	if strings.TrimSpace(user) != user {
		return fmt.Errorf("%s must not have leading or trailing whitespace", userField)
	}
	if len(user) > 255 || len(pass) > 255 {
		return fmt.Errorf("%s and %s must each be 1 to 255 bytes", userField, passField)
	}
	return nil
}

func validateSOCKS5Upstream(addr string) error {
	if addr == "" {
		return nil
	}
	if strings.TrimSpace(addr) != addr {
		return fmt.Errorf("socks5.upstream must not have leading or trailing whitespace")
	}
	switch {
	case strings.HasPrefix(addr, "@"):
		if strings.TrimSpace(addr[1:]) == "" || strings.TrimSpace(addr[1:]) != addr[1:] {
			return fmt.Errorf("socks5.upstream virtual address %q must have a non-empty name", addr)
		}
	case strings.HasPrefix(addr, "$"):
		peer, resource, ok := strings.Cut(addr[1:], "/")
		if !ok || peer == "" || resource == "" {
			return fmt.Errorf("socks5.upstream %q must be $peer/resource", addr)
		}
	case strings.HasPrefix(addr, "unix://"):
		if strings.TrimSpace(strings.TrimPrefix(addr, "unix://")) == "" {
			return fmt.Errorf("socks5.upstream unix socket %q must have a non-empty path", addr)
		}
	case strings.HasPrefix(addr, "/"):
		return nil
	default:
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("socks5.upstream %q must be host:port, @name, unix path, or $peer/resource", addr)
		}
	}
	return nil
}

// HttpProxyConfig configures the built-in HTTP proxy.
// Plain HTTP requests and CONNECT targets are dialled directly unless
// Socks5Proxy is configured.
type HttpProxyConfig struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen,omitempty"` // default "127.0.0.1:8080"
	// Socks5Proxy is an optional upstream SOCKS5 proxy used when the CONNECT
	// target is a plain TCP address.
	// Supported formats match ftun.socks5_proxy:
	//   "host:port"                — plain TCP SOCKS5 proxy
	//   "@name"                    — virtual in-process SOCKS5 proxy
	//   "$peer_name/resource_name" — P2P tunnel used as SOCKS5 proxy
	Socks5Proxy string `yaml:"socks5_proxy,omitempty"`
}

// ReverseRouteConfig defines a single reverse-proxy route.
// Route matching uses Path as a regular expression against request URL.Path.
// Backends entries support:
//
//	"host:port"                — plain TCP backend (or TLS when tls_backend is true)
//	"/path/to.sock"            — Unix socket backend
//	"unix:///path/to.sock"     — Unix socket backend
//	"@name"                    — virtual in-process backend
//	"$peer_name/resource_name" — P2P tunnel backend
//
// When tls_backend is true, pnet wraps the backend connection with TLS (HTTP or WebSocket).
// TLS verification:
//   - tls_insecure_skip_verify: true — skip backend certificate verification
//   - tls_cert set — verify backend using the PEM CA bundle (mutually exclusive with tls_insecure_skip_verify)
//   - neither set — verify using system root CAs
type ReverseRouteConfig struct {
	Path                  string   `yaml:"path"`
	Target                string   `yaml:"target,omitempty"`
	Backends              []string `yaml:"backends"`
	TLSBackend            bool     `yaml:"tls_backend,omitempty"`
	TlsCert               string   `yaml:"tls_cert,omitempty"`
	TLSInsecureSkipVerify bool     `yaml:"tls_insecure_skip_verify,omitempty"`
	RemoveHeaders         []string `yaml:"remove_headers,omitempty"`
	OverHeaders           []string `yaml:"over_headers,omitempty"`
	LogFile               string   `yaml:"log_file,omitempty"`
}

// ReverseProxyConfig configures an HTTP reverse proxy.
// Routes are keyed by host matcher:
//
//	"*"              — wildcard host
//	"example.com"    — exact host
//	"~^.*\\.corp$"    — regex host matcher (leading '~')
type ReverseProxyConfig struct {
	Enabled bool                            `yaml:"enabled"`
	Listen  string                          `yaml:"listen,omitempty"` // default "127.0.0.1:18080"
	Routes  map[string][]ReverseRouteConfig `yaml:"routes,omitempty"`
}

// SniRouteConfig maps an SNI pattern to a backend address.
// Exact matches and "*.suffix" wildcard prefixes are both supported.
type SniRouteConfig struct {
	SNI     string `yaml:"sni"`     // exact hostname or "*.example.com" wildcard
	Backend string `yaml:"backend"` // host:port, unix socket, @virtual, or $peer_name/resource_name
	// PlainBackend controls how the backend connection is made.
	//   false (default) – TLS passthrough: the raw TLS bytes (including the
	//                     ClientHello) are forwarded verbatim; the backend
	//                     must speak TLS itself.
	//   true            – TLS termination: pnet completes the TLS handshake
	//                     with the client using tls_cert/tls_key (or an
	//                     auto-generated self-signed cert when both are empty)
	//                     and then
	//                     connects to the backend over plain TCP.
	PlainBackend bool `yaml:"plain_backend,omitempty"`
	// TLSBridge terminates the client-side TLS session at pnet and then opens a
	// new TLS session to the configured backend.
	TLSBridge bool `yaml:"tls_bridge,omitempty"`
	// TlsCert and TlsKey are PEM files for this specific SNI route.
	// Optional when plain_backend or tls_bridge is true. If both are omitted,
	// sniproxy generates an in-memory self-signed certificate for this SNI route.
	TlsCert string `yaml:"tls_cert,omitempty"`
	TlsKey  string `yaml:"tls_key,omitempty"`
	// TlsClientCA provides the CA bundle used for client certificate
	// verification on TLS-terminating routes.
	// When effective, clients must present a certificate issued by this CA.
	// Ignored unless plain_backend or tls_bridge is true.
	TlsClientCA string `yaml:"tls_client_ca,omitempty"`
}

// SniProxyConfig configures the built-in SNI-based TCP proxy.
// Routes TLS connections based on the SNI hostname.
type SniProxyConfig struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen,omitempty"` // default "0.0.0.0:8443"; also supports @virtual and Unix sockets
	// TlsCert and TlsKey are optional default PEM files used by
	// TLS-terminating routes when the route itself does not set tls_cert/tls_key.
	// If both route-level and global values are omitted, sniproxy generates an
	// in-memory self-signed certificate for that route.
	TlsCert string `yaml:"tls_cert,omitempty"`
	TlsKey  string `yaml:"tls_key,omitempty"`
	// TlsClientCA is an optional default client CA PEM file used by
	// TLS-terminating routes when the route itself does not set tls_client_ca.
	// Passthrough routes ignore this setting.
	TlsClientCA string `yaml:"tls_client_ca,omitempty"`
	// Routes maps SNI hostnames to backend addresses. Connections without a
	// matching route are rejected.
	Routes []SniRouteConfig `yaml:"routes,omitempty"`
}

// SshAuthUserConfig describes a single SSH user.
// Password must be stored as a bcrypt hash. Empty disables password auth.
type SshAuthUserConfig struct {
	User     string   `yaml:"user"`
	Password string   `yaml:"password,omitempty"`  // bcrypt hash; empty = no password auth
	AuthKeys []string `yaml:"auth_keys,omitempty"` // OpenSSH authorized_keys lines
}

// SshServiceConfig configures the built-in SSH server.
// The listen address supports TCP, Unix sockets and virtual addresses ("@name").
// If HostKeys is empty, the node's own NodeKeyFile is used as the SSH host key.
type SshServiceConfig struct {
	Enabled  bool                `yaml:"enabled"`
	Listen   string              `yaml:"listen,omitempty"`    // default "127.0.0.1:2222"
	HostKeys []string            `yaml:"host_keys,omitempty"` // PEM key files; defaults to NodeKeyFile
	Users    []SshAuthUserConfig `yaml:"users,omitempty"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var raw struct {
		P2P map[string]any `yaml:"p2p"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if _, ok := raw.P2P["quic_max_incoming_streams"]; ok {
		return nil, fmt.Errorf("p2p.quic_max_incoming_streams has been removed; use p2p.streams_per_peer")
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if len(cfg.P2P.ListenAddrs) == 0 {
		cfg.P2P.ListenAddrs = []string{"/ip4/0.0.0.0/tcp/4101", "/ip4/0.0.0.0/udp/4101/quic-v1"}
	}

	return &cfg, nil
}

func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}
	if len(c.P2P.CAFiles) == 0 {
		return fmt.Errorf("p2p.ca_files is required")
	}
	if c.P2P.NodeCertFile == "" {
		return fmt.Errorf("p2p.node_cert_file is required")
	}
	if c.P2P.NodeKeyFile == "" {
		return fmt.Errorf("p2p.node_key_file is required")
	}
	if strings.TrimSpace(c.P2P.ObfsKey) != "" {
		decoded, err := hex.DecodeString(strings.TrimSpace(c.P2P.ObfsKey))
		if err != nil {
			return fmt.Errorf("p2p.obfs_key must be a 64-character hex string: %w", err)
		}
		if len(decoded) != 32 {
			return fmt.Errorf("p2p.obfs_key must decode to 32 bytes, got %d", len(decoded))
		}
	}
	if c.P2P.StreamsPerPeer < 0 {
		return fmt.Errorf("p2p.streams_per_peer must be >= 0")
	}
	if c.P2P.SystemStreams < 0 {
		return fmt.Errorf("p2p.system_streams must be >= 0")
	}
	if c.VirtualNetwork.BufferSize < 0 || c.VirtualNetwork.BufferSize > MaxVirtualNetworkBufferSize {
		return fmt.Errorf("virtual_network.buffer_size must be between 0 and %d", MaxVirtualNetworkBufferSize)
	}
	if err := c.P2P.ACL.Validate(); err != nil {
		return err
	}
	if err := c.P2P.PathOptimization.Validate(); err != nil {
		return err
	}
	if _, err := c.P2P.TunnelIdlePolicy(); err != nil {
		return err
	}
	for _, addr := range c.P2P.BootAddrs {
		if containsUnsupportedConnectCertAddr(addr) {
			return fmt.Errorf("boot_addr %s is not supported", addr)
		}
		if err := validateWebsocketHTTPPathAddr(addr, "boot_addr"); err != nil {
			return err
		}
	}
	for _, addr := range c.P2P.ListenAddrs {
		if containsUnsupportedConnectCertAddr(addr) {
			return fmt.Errorf("listen addr %s is not supported", addr)
		}
		if err := validateWebsocketHTTPPathAddr(addr, "listen_addr"); err != nil {
			return err
		}
	}
	for _, addr := range c.P2P.ExternalAddrs {
		if err := validateWebsocketHTTPPathAddr(addr, "external_addr"); err != nil {
			return err
		}
	}
	if err := validateFtun(c.Ftun); err != nil {
		return err
	}
	if err := c.Vpn.Validate(); err != nil {
		return err
	}
	if err := c.HttpTun.Validate(); err != nil {
		return err
	}
	if err := c.Enroll.Validate(); err != nil {
		return err
	}
	if err := c.EnrollServer.Validate(); err != nil {
		return err
	}
	if err := c.WebUI.Validate(); err != nil {
		return err
	}
	if err := c.Socks5.Validate(); err != nil {
		return err
	}
	for idx, user := range c.SshService.Users {
		if strings.TrimSpace(user.Password) == "" {
			continue
		}
		cost, err := bcrypt.Cost([]byte(user.Password))
		if err != nil || cost < bcrypt.DefaultCost {
			return fmt.Errorf("ssh_service.users[%d].password must be a valid bcrypt hash with cost >= %d", idx, bcrypt.DefaultCost)
		}
	}
	return nil
}

// ValidateFtun validates local port-forward tunnel entries.
func ValidateFtun(entries []FtunConfig) error {
	seenFtun := make(map[string]int, len(entries))
	for idx, entry := range entries {
		listen := strings.TrimSpace(entry.Listen)
		if listen == "" {
			return fmt.Errorf("ftun entry %d: listen is required", idx+1)
		}
		if listen != entry.Listen {
			return fmt.Errorf("ftun entry %d: listen must not have leading or trailing whitespace", idx+1)
		}
		target := strings.TrimSpace(entry.Target)
		if target == "" {
			return fmt.Errorf("ftun entry %d: target is required", idx+1)
		}
		if target != entry.Target {
			return fmt.Errorf("ftun entry %d: target must not have leading or trailing whitespace", idx+1)
		}
		if entry.Socks5Proxy != strings.TrimSpace(entry.Socks5Proxy) {
			return fmt.Errorf("ftun entry %d: socks5_proxy must not have leading or trailing whitespace", idx+1)
		}
		if strings.HasPrefix(target, "$") {
			parts := strings.SplitN(target[1:], "/", 2)
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				return fmt.Errorf("ftun entry %d: invalid p2p target %q: expected $peer_name/resource_name", idx+1, target)
			}
		}
		if err := validateFtunUDP(idx, listen, target); err != nil {
			return err
		}
		if prev, ok := seenFtun[listen]; ok {
			return fmt.Errorf("duplicate ftun listen address %q at entries %d and %d", listen, prev+1, idx+1)
		}
		seenFtun[listen] = idx
	}
	return nil
}

func validateFtun(entries []FtunConfig) error {
	return ValidateFtun(entries)
}

func validateFtunUDP(idx int, listen, target string) error {
	if !strings.HasPrefix(listen, "udp://") {
		return nil
	}
	addr := strings.TrimPrefix(listen, "udp://")
	if _, portText, err := net.SplitHostPort(addr); err != nil || !isValidUDPPort(portText, true) {
		return fmt.Errorf("ftun entry %d: invalid UDP listen address %q: expected udp://host:port", idx+1, listen)
	}
	if strings.HasPrefix(target, "$") || strings.HasPrefix(target, "@") || strings.HasPrefix(target, "/") || strings.HasPrefix(target, "unix://") {
		return fmt.Errorf("ftun entry %d: UDP target must be host:port", idx+1)
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil || host == "" || !isValidUDPPort(portText, false) {
		return fmt.Errorf("ftun entry %d: invalid UDP target %q: expected host:port", idx+1, target)
	}
	normalizedHost := strings.TrimSuffix(strings.ToLower(host), ".")
	if strings.HasSuffix(normalizedHost, ".pnet") && normalizedHost != "host.pnet" {
		return fmt.Errorf("ftun entry %d: UDP target %q cannot use .pnet tunnel address", idx+1, target)
	}
	return nil
}

func isValidUDPPort(portText string, allowZero bool) bool {
	port, err := strconv.Atoi(portText)
	if err != nil || port > 65535 {
		return false
	}
	if allowZero {
		return port >= 0
	}
	return port >= 1
}

func containsUnsupportedConnectCertAddr(raw string) bool {
	addr := strings.ToLower(strings.TrimSpace(raw))
	return strings.Contains(addr, "/webtransport") || strings.Contains(addr, "/webrtc")
}

func validateWebsocketHTTPPathAddr(raw, field string) error {
	maddr, err := ma.NewMultiaddr(strings.TrimSpace(raw))
	if err != nil {
		return nil
	}
	var hasHTTPPath, hasWS bool
	for _, c := range maddr {
		switch c.Protocol().Code {
		case ma.P_HTTP_PATH:
			hasHTTPPath = true
		case ma.P_WS, ma.P_WSS:
			hasWS = true
		}
	}
	if hasHTTPPath && !hasWS {
		return fmt.Errorf("%s %s: http-path requires a websocket component (/ws or /tls/ws)", field, raw)
	}
	return nil
}
