package config

import (
	"path/filepath"
	"testing"
)

func TestEnrollServerValidate(t *testing.T) {
	valid := EnrollServerConfig{
		Enabled:    true,
		Listen:     "0.0.0.0:8443",
		CACertFile: "inter.crt",
		CAKeyFile:  "inter.key",
		StateFile:  "enroll.json",
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	if valid.CertDaysValue() != DefaultEnrollCertDays || valid.PendingTTLValue() != DefaultEnrollPendingTTL {
		t.Fatal("unexpected defaults")
	}
	cases := map[string]func(c *EnrollServerConfig){
		"listen":      func(c *EnrollServerConfig) { c.Listen = "8443" },
		"public_addr": func(c *EnrollServerConfig) { c.PublicAddr = "example.com" },
		"ca":          func(c *EnrollServerConfig) { c.CAKeyFile = "" },
		"state":       func(c *EnrollServerConfig) { c.StateFile = "" },
		"pending_ttl": func(c *EnrollServerConfig) { c.PendingTTL = "soon" },
		"pattern":     func(c *EnrollServerConfig) { c.NamePattern = "(" },
	}
	for name, mutate := range cases {
		c := valid
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if err := (EnrollServerConfig{Listen: "bad"}).Validate(); err != nil {
		t.Fatalf("disabled config must not be validated: %v", err)
	}
}

func TestEnrollClientValidate(t *testing.T) {
	if err := (EnrollConfig{}).Validate(); err != nil {
		t.Fatal(err)
	}
	if (EnrollConfig{}).AutoRenewEnabled() {
		t.Fatal("auto-renew requires a server")
	}
	if err := (EnrollConfig{Server: "ctl:8443"}).Validate(); err == nil {
		t.Fatal("server_peername is required")
	}
	off := false
	c := EnrollConfig{Server: "ctl:8443", ServerPeerName: "center", AutoRenew: &off}
	if err := c.Validate(); err != nil || c.AutoRenewEnabled() {
		t.Fatalf("err=%v renew=%v", err, c.AutoRenewEnabled())
	}
}

func TestCRLCacheDirDefault(t *testing.T) {
	p := P2PConfig{NodeCertFile: filepath.Join("etc", "pnet", "node.crt")}
	if got, want := p.CRLCacheDirValue(), filepath.Join("etc", "pnet", "crl-cache"); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
	p.CRLCacheDir = "/var/lib/pnet/crl"
	if p.CRLCacheDirValue() != "/var/lib/pnet/crl" {
		t.Fatal("explicit crl_cache_dir ignored")
	}
}
