package config

import (
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	DefaultEnrollCertDays    = 30
	DefaultEnrollPendingTTL  = time.Hour
	DefaultEnrollMaxPending  = 100
	DefaultEnrollNamePattern = `^[a-z0-9][a-z0-9-]{0,62}$`
)

// EnrollConfig is written by `pnet join` and points a node at the enroll
// server that issued its certificate so it can renew before expiry.
type EnrollConfig struct {
	// Server is the enroll server address host:port.
	Server string `yaml:"server,omitempty"`
	// ServerPeerName is the member node that runs the enroll server. Renewal
	// rejects a response signed for a different peername.
	ServerPeerName string `yaml:"server_peername,omitempty"`
	// TLS dials the enroll server with HTTPS and does not verify the outer
	// certificate. The server still speaks HTTP; set this when a TLS
	// terminator (Cloudflare, stunnel) sits in front of it.
	TLS bool `yaml:"tls,omitempty"`
	// AutoRenew renews the node certificate after 2/3 of its lifetime.
	// Nil means enabled when Server is set.
	AutoRenew *bool `yaml:"auto_renew,omitempty"`
}

func (c EnrollConfig) AutoRenewEnabled() bool {
	return strings.TrimSpace(c.Server) != "" && (c.AutoRenew == nil || *c.AutoRenew)
}

func (c EnrollConfig) Validate() error {
	if strings.TrimSpace(c.Server) == "" {
		return nil
	}
	if _, _, err := net.SplitHostPort(c.Server); err != nil {
		return fmt.Errorf("enroll.server must be host:port: %w", err)
	}
	if strings.TrimSpace(c.ServerPeerName) == "" {
		return fmt.Errorf("enroll.server_peername is required when enroll.server is set")
	}
	return nil
}

// EnrollServerConfig runs the enrollment service inside this node. It signs
// node certificates with an online intermediate CA after admin approval (or a
// pre-auth key) and hands out a bootstrap config.
type EnrollServerConfig struct {
	Enabled bool `yaml:"enabled"`
	// Listen is the HTTP listen address, e.g. 0.0.0.0:8443.
	Listen string `yaml:"listen,omitempty"`
	// PublicAddr is the host:port clients dial; embedded in join tokens.
	// Defaults to Listen.
	PublicAddr string `yaml:"public_addr,omitempty"`
	// PublicTLS makes join tokens dial HTTPS without verifying the outer
	// certificate. Use it when Cloudflare or another TLS terminator proxies
	// to Listen. This server still speaks HTTP.
	PublicTLS bool `yaml:"public_tls,omitempty"`
	// CACertFile / CAKeyFile hold the online issuing CA (an intermediate with
	// pathlen 0 is recommended; keep the root offline).
	CACertFile string `yaml:"ca_cert_file,omitempty"`
	CAKeyFile  string `yaml:"ca_key_file,omitempty"`
	// StateFile stores nodes, pending requests, auth keys and revocations.
	StateFile string `yaml:"state_file,omitempty"`
	// CertDays is the issued certificate lifetime. Default 30.
	CertDays int `yaml:"cert_days,omitempty"`
	// PendingTTL bounds how long an unapproved request is kept. Default 1h.
	PendingTTL string `yaml:"pending_ttl,omitempty"`
	// MaxPending caps outstanding requests. Default 100.
	MaxPending int `yaml:"max_pending,omitempty"`
	// NamePattern restricts requested peernames.
	NamePattern string `yaml:"name_pattern,omitempty"`
	// DefaultGroups apply when approval does not specify groups.
	DefaultGroups []string `yaml:"default_groups,omitempty"`
	// BootAddrs handed to clients. Defaults to this node's public addresses.
	BootAddrs []string `yaml:"boot_addrs,omitempty"`
	// ClientTemplateFile is an optional pnet.yml template merged into the
	// bootstrap config (cert/key/ca paths are always set by the client).
	ClientTemplateFile string `yaml:"client_template_file,omitempty"`
}

func (c EnrollServerConfig) CertDaysValue() int {
	if c.CertDays > 0 {
		return c.CertDays
	}
	return DefaultEnrollCertDays
}

func (c EnrollServerConfig) PendingTTLValue() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(c.PendingTTL)); err == nil && d > 0 {
		return d
	}
	return DefaultEnrollPendingTTL
}

func (c EnrollServerConfig) MaxPendingValue() int {
	if c.MaxPending > 0 {
		return c.MaxPending
	}
	return DefaultEnrollMaxPending
}

func (c EnrollServerConfig) NamePatternValue() string {
	if strings.TrimSpace(c.NamePattern) != "" {
		return c.NamePattern
	}
	return DefaultEnrollNamePattern
}

func (c EnrollServerConfig) PublicAddrValue() string {
	if strings.TrimSpace(c.PublicAddr) != "" {
		return c.PublicAddr
	}
	return c.Listen
}

func (c EnrollServerConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("enroll_server.listen must be host:port: %w", err)
	}
	if c.PublicAddr != "" {
		if _, _, err := net.SplitHostPort(c.PublicAddr); err != nil {
			return fmt.Errorf("enroll_server.public_addr must be host:port: %w", err)
		}
	}
	if strings.TrimSpace(c.CACertFile) == "" || strings.TrimSpace(c.CAKeyFile) == "" {
		return fmt.Errorf("enroll_server.ca_cert_file and ca_key_file are required")
	}
	if strings.TrimSpace(c.StateFile) == "" {
		return fmt.Errorf("enroll_server.state_file is required")
	}
	if c.CertDays < 0 {
		return fmt.Errorf("enroll_server.cert_days must be >= 0")
	}
	if c.PendingTTL != "" {
		if d, err := time.ParseDuration(c.PendingTTL); err != nil || d <= 0 {
			return fmt.Errorf("enroll_server.pending_ttl must be a positive duration")
		}
	}
	if c.MaxPending < 0 {
		return fmt.Errorf("enroll_server.max_pending must be >= 0")
	}
	if _, err := regexp.Compile(c.NamePatternValue()); err != nil {
		return fmt.Errorf("enroll_server.name_pattern: %w", err)
	}
	return nil
}

// CRLCacheDirValue returns the directory for persisted gossip CRLs.
func (c P2PConfig) CRLCacheDirValue() string {
	if strings.TrimSpace(c.CRLCacheDir) != "" {
		return c.CRLCacheDir
	}
	if c.NodeCertFile == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.NodeCertFile), "crl-cache")
}
