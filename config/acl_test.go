package config

import (
	"strings"
	"testing"
)

func TestParseAndValidateACLFile(t *testing.T) {
	t.Run("empty and comment-only allowed", func(t *testing.T) {
		for _, raw := range []string{"", "   \n# comment only\n"} {
			cfg, err := ParseACLFile([]byte(raw))
			if err != nil {
				t.Fatalf("ParseACLFile(%q) unexpected error: %v", raw, err)
			}
			if cfg != nil {
				t.Fatalf("expected nil ACLConfig for empty file, got %+v", cfg)
			}
			if err := ValidateACLFile([]byte(raw)); err != nil {
				t.Fatalf("ValidateACLFile(%q) unexpected error: %v", raw, err)
			}
		}
	})

	t.Run("valid full acl file", func(t *testing.T) {
		raw := `
default_policy: deny
groups:
  temp:
    - temp.example.test
  ops:
    - center
    - web-01
acls:
  - action: accept
    src: ["*", "group:temp", "peer:temp.example.test"]
    dst: ["*", "*:control", "group:ops:vpn", "peer:center:ssh-admin"]
  - action: deny
    src: ["group:temp"]
    dst: ["peer:center:db-prod"]
`
		cfg, err := ParseACLFile([]byte(raw))
		if err != nil {
			t.Fatalf("ParseACLFile valid: %v", err)
		}
		if cfg == nil || cfg.DefaultPolicyValue() != ACLDefaultDeny {
			t.Fatalf("unexpected parsed ACLConfig: %+v", cfg)
		}
		if len(cfg.Groups["temp"]) != 1 || len(cfg.ACLs) != 2 {
			t.Fatalf("unexpected groups/acls: %+v", cfg)
		}
	})

	t.Run("rejects unknown fields and multi-document YAML", func(t *testing.T) {
		if err := ValidateACLFile([]byte("default_policy: deny\nunknown_field: 123\n")); err == nil {
			t.Fatal("expected unknown field error")
		}
		multi := "default_policy: deny\n---\ndefault_policy: same-group\n"
		if err := ValidateACLFile([]byte(multi)); err == nil || !strings.Contains(err.Error(), "multi-document") {
			t.Fatalf("expected multi-document error, got %v", err)
		}
	})

	invalidCases := []struct {
		name string
		yaml string
	}{
		{"invalid default_policy", "default_policy: allow\n"},
		{"empty group name", "groups:\n  \"\": [node-a]\n"},
		{"whitespace group name", "groups:\n  \"bad group\": [node-a]\n"},
		{"colon group name", "groups:\n  \"bad:group\": [node-a]\n"},
		{"empty peer in group", "groups:\n  ops: [\"\"]\n"},
		{"whitespace peer in group", "groups:\n  ops: [\"node a\"]\n"},
		{"invalid action", "acls:\n  - action: allow\n    src: ['*']\n    dst: ['*']\n"},
		{"empty src", "acls:\n  - action: accept\n    src: []\n    dst: ['*']\n"},
		{"empty dst", "acls:\n  - action: accept\n    src: ['*']\n    dst: []\n"},
		{"bad src kind", "acls:\n  - action: accept\n    src: ['role:admin']\n    dst: ['*']\n"},
		{"bad src empty name", "acls:\n  - action: accept\n    src: ['peer:']\n    dst: ['*']\n"},
		{"bad src whitespace", "acls:\n  - action: accept\n    src: ['group:a b']\n    dst: ['*']\n"},
		{"bad src extra colon", "acls:\n  - action: accept\n    src: ['peer:node:ssh']\n    dst: ['*']\n"},
		{"bad dst missing cap", "acls:\n  - action: accept\n    src: ['*']\n    dst: ['peer:center']\n"},
		{"bad dst empty cap", "acls:\n  - action: accept\n    src: ['*']\n    dst: ['peer:center:']\n"},
		{"bad dst wildcard empty cap", "acls:\n  - action: accept\n    src: ['*']\n    dst: ['*:']\n"},
		{"bad dst empty target", "acls:\n  - action: accept\n    src: ['*']\n    dst: ['group::ssh']\n"},
		{"bad dst whitespace target", "acls:\n  - action: accept\n    src: ['*']\n    dst: ['peer:bad name:ssh']\n"},
		{"bad dst whitespace cap", "acls:\n  - action: accept\n    src: ['*']\n    dst: ['peer:center:bad cap']\n"},
		{"bad dst kind", "acls:\n  - action: accept\n    src: ['*']\n    dst: ['tag:ops:ssh']\n"},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateACLFile([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected validation failure for %s:\n%s", tc.name, tc.yaml)
			}
		})
	}
}

func TestACLConfigCloneDeepCopy(t *testing.T) {
	var nilACL *ACLConfig
	if nilACL.Clone() != nil {
		t.Fatal("nil Clone should return nil")
	}
	orig := &ACLConfig{
		DefaultPolicy: ACLDefaultDeny,
		Groups:        map[string][]string{"ops": {"a", "b"}},
		ACLs: []ACLRule{
			{Action: "accept", Src: []string{"group:ops"}, Dst: []string{"peer:center:control"}},
		},
	}
	cp := orig.Clone()
	cp.Groups["ops"][0] = "mutated"
	cp.ACLs[0].Src[0] = "peer:evil"
	cp.ACLs[0].Dst[0] = "*"

	if orig.Groups["ops"][0] != "a" {
		t.Fatalf("orig.Groups mutated: %v", orig.Groups)
	}
	if orig.ACLs[0].Src[0] != "group:ops" || orig.ACLs[0].Dst[0] != "peer:center:control" {
		t.Fatalf("orig.ACLs mutated: %+v", orig.ACLs)
	}
}

func TestACLAllowCapabilityAndInboundConn(t *testing.T) {
	center := ACLPeer{PeerName: "center", Groups: []string{"ops"}}
	web := ACLPeer{PeerName: "web-01", Groups: []string{"OPS"}}
	temp := ACLPeer{PeerName: "temp.example.test", Groups: []string{"temp"}}

	t.Run("nil ACL falls back to same-group", func(t *testing.T) {
		var acl *ACLConfig
		if !acl.AllowCapability(web, center, "api") || !acl.AllowInboundConn(web, center) {
			t.Fatal("expected same-group peers to be allowed when ACL is nil")
		}
		if acl.AllowCapability(temp, center, ACLCapControl) || acl.AllowInboundConn(temp, center) {
			t.Fatal("expected cross-group peers to be denied when ACL is nil")
		}
	})

	t.Run("deny beats accept beats default_policy", func(t *testing.T) {
		acl := &ACLConfig{
			DefaultPolicy: ACLDefaultSameGroup,
			ACLs: []ACLRule{
				{Action: "accept", Src: []string{"peer:temp.example.test"}, Dst: []string{"peer:center:*"}},
				{Action: "deny", Src: []string{"group:temp"}, Dst: []string{"peer:center:db-prod"}},
				{Action: "deny", Src: []string{"peer:web-01"}, Dst: []string{"peer:center:secret"}},
			},
		}
		if !acl.AllowCapability(temp, center, ACLCapControl) {
			t.Fatal("temp should have control via wildcard accept")
		}
		if !acl.AllowCapability(temp, center, "web-api") {
			t.Fatal("temp should have web-api via wildcard accept")
		}
		if acl.AllowCapability(temp, center, "db-prod") {
			t.Fatal("deny rule must override wildcard accept for db-prod")
		}
		if !acl.AllowInboundConn(temp, center) {
			t.Fatal("temp should be allowed inbound conn to center")
		}
		// Directional: center -> temp is NOT granted!
		if acl.AllowCapability(center, temp, "temp-api") || acl.AllowInboundConn(center, temp) {
			t.Fatal("rules must be strictly directional")
		}
		// Same-group web -> center allowed except denied secret.
		if !acl.AllowCapability(web, center, "web-api") {
			t.Fatal("same-group web -> center should be allowed by default_policy: same-group")
		}
		if acl.AllowCapability(web, center, "secret") {
			t.Fatal("explicit deny must override same-group default")
		}
	})

	t.Run("dynamic groups merge with cert groups", func(t *testing.T) {
		contractor := ACLPeer{PeerName: "ext-01", Groups: []string{"external"}}
		acl := &ACLConfig{
			DefaultPolicy: ACLDefaultSameGroup,
			Groups: map[string][]string{
				"ops":        {"EXT-01"},
				"vpn-client": {"ext-01"},
			},
			ACLs: []ACLRule{
				{Action: "deny", Src: []string{"group:vpn-client"}, Dst: []string{"peer:center:admin"}},
			},
		}
		// Dynamic group "ops" grants same-group fallback with center
		if !acl.AllowCapability(contractor, center, "metrics") {
			t.Fatal("dynamic group should participate in same-group fallback")
		}
		// Dynamic group "vpn-client" triggers deny rule
		if acl.AllowCapability(contractor, center, "admin") {
			t.Fatal("dynamic group should match deny rule")
		}
	})

	t.Run("default_policy deny requires explicit accept", func(t *testing.T) {
		acl := &ACLConfig{
			DefaultPolicy: ACLDefaultDeny,
			ACLs: []ACLRule{
				{Action: "accept", Src: []string{"group:temp"}, Dst: []string{"peer:center:ssh-only"}},
			},
		}
		// Same-group peers are denied when default_policy is deny
		if acl.AllowCapability(web, center, ACLCapControl) || acl.AllowInboundConn(web, center) {
			t.Fatal("same-group peers must be denied under default_policy: deny without accept rule")
		}
		// temp can connect to center because ssh-only is accepted
		if !acl.AllowInboundConn(temp, center) {
			t.Fatal("temp should be allowed inbound conn for accepted resource ssh-only")
		}
		if !acl.AllowCapability(temp, center, "ssh-only") {
			t.Fatal("temp should be allowed ssh-only")
		}
		if acl.AllowCapability(temp, center, ACLCapControl) || acl.AllowCapability(temp, center, ACLCapVPN) || acl.AllowCapability(temp, center, "other") {
			t.Fatal("temp must not receive capabilities other than ssh-only")
		}
	})

	t.Run("AllowInboundConn handles wildcard deny and partial denies", func(t *testing.T) {
		// Wildcard deny overrides same-group and wildcard accept.
		aclWildcardDeny := &ACLConfig{
			DefaultPolicy: ACLDefaultSameGroup,
			ACLs: []ACLRule{
				{Action: "accept", Src: []string{"peer:web-01"}, Dst: []string{"peer:center:*"}},
				{Action: "deny", Src: []string{"peer:web-01"}, Dst: []string{"peer:center:*"}},
			},
		}
		if aclWildcardDeny.AllowInboundConn(web, center) {
			t.Fatal("wildcard deny must reject inbound connection")
		}

		// Denying only :control still permits same-group :vpn.
		aclControlOnlyDeny := &ACLConfig{
			DefaultPolicy: ACLDefaultSameGroup,
			ACLs: []ACLRule{
				{Action: "deny", Src: []string{"peer:web-01"}, Dst: []string{"peer:center:control"}},
			},
		}
		if aclControlOnlyDeny.AllowCapability(web, center, ACLCapControl) {
			t.Fatal("control should be denied")
		}
		if !aclControlOnlyDeny.AllowCapability(web, center, ACLCapVPN) {
			t.Fatal("vpn should still be allowed via same-group")
		}
		if !aclControlOnlyDeny.AllowInboundConn(web, center) {
			t.Fatal("inbound conn should still be allowed when vpn is permitted")
		}

		// Denying BOTH :control and :vpn under default_policy: same-group still
		// permits inbound connections for same-group resources unless :* is denied.
		aclControlAndVPNDenied := &ACLConfig{
			DefaultPolicy: ACLDefaultSameGroup,
			ACLs: []ACLRule{
				{Action: "deny", Src: []string{"peer:web-01"}, Dst: []string{"peer:center:control", "peer:center:vpn"}},
			},
		}
		if aclControlAndVPNDenied.AllowCapability(web, center, ACLCapControl) {
			t.Fatal("control should be denied")
		}
		if aclControlAndVPNDenied.AllowCapability(web, center, ACLCapVPN) {
			t.Fatal("vpn should be denied")
		}
		if !aclControlAndVPNDenied.AllowCapability(web, center, "web-api") {
			t.Fatal("resource web-api should still be allowed via same-group fallback")
		}
		if !aclControlAndVPNDenied.AllowInboundConn(web, center) {
			t.Fatal("inbound conn should still be allowed under same-group when only control+vpn are denied")
		}

		// Accept specific resource cancelled by deny of same resource under default_policy: deny.
		aclCancelled := &ACLConfig{
			DefaultPolicy: ACLDefaultDeny,
			ACLs: []ACLRule{
				{Action: "accept", Src: []string{"peer:temp.example.test"}, Dst: []string{"peer:center:ssh"}},
				{Action: "deny", Src: []string{"peer:temp.example.test"}, Dst: []string{"peer:center:ssh"}},
			},
		}
		if aclCancelled.AllowInboundConn(temp, center) {
			t.Fatal("cancelled accept rule should not allow inbound connection")
		}

		// Accept wildcard with only control denied under default_policy: deny -> vpn still allowed.
		aclPartialWild := &ACLConfig{
			DefaultPolicy: ACLDefaultDeny,
			ACLs: []ACLRule{
				{Action: "accept", Src: []string{"peer:temp.example.test"}, Dst: []string{"peer:center:*"}},
				{Action: "deny", Src: []string{"peer:temp.example.test"}, Dst: []string{"peer:center:control"}},
			},
		}
		if !aclPartialWild.AllowInboundConn(temp, center) {
			t.Fatal("wildcard accept with only control denied should still permit inbound connection")
		}
	})

	t.Run("invalid default_policy fails closed in AllowCapability and AllowInboundConn", func(t *testing.T) {
		acl := &ACLConfig{
			DefaultPolicy: "allow-all",
		}
		if acl.AllowCapability(web, center, "api") {
			t.Fatal("invalid DefaultPolicy must fail closed in AllowCapability even for same-group peers")
		}
		if acl.AllowCapability(web, center, ACLCapControl) {
			t.Fatal("invalid DefaultPolicy must fail closed for control capability")
		}
		if acl.AllowInboundConn(web, center) {
			t.Fatal("invalid DefaultPolicy must fail closed in AllowInboundConn even for same-group peers")
		}
	})
}

func TestConfigAndSupplementValidateACL(t *testing.T) {
	cfg := &Config{
		P2P: P2PConfig{
			CAFiles:      []string{"ca.crt"},
			NodeCertFile: "node.crt",
			NodeKeyFile:  "node.key",
			ACL: &ACLConfig{
				DefaultPolicy: "invalid-mode",
			},
		},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Config.Validate should reject invalid p2p.acl")
	}

	if err := ValidateSupplement([]byte("p2p:\n  acl:\n    default_policy: invalid-mode\n")); err == nil {
		t.Fatal("ValidateSupplement should reject invalid p2p.acl")
	}
	if err := ValidateSupplement([]byte("p2p:\n  acl:\n    default_policy: deny\n    acls:\n      - action: accept\n        src: ['group:ops']\n        dst: ['*:control']\n")); err != nil {
		t.Fatalf("ValidateSupplement valid p2p.acl: %v", err)
	}
}
