package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

const (
	ACLDefaultSameGroup = "same-group"
	ACLDefaultDeny      = "deny"
	ACLCapAll           = "*"
	ACLCapControl       = "control"
	ACLCapVPN           = "vpn"
)

// ACLRule defines a directional authorization rule evaluated on the receiver.
type ACLRule struct {
	Action string   `yaml:"action"` // accept | deny
	Src    []string `yaml:"src"`
	Dst    []string `yaml:"dst"`
}

// ACLConfig defines central receiver-enforced authorization rules and dynamic
// logical groups distributed via config_dir/_acl.yml or local p2p.acl.
type ACLConfig struct {
	DefaultPolicy string              `yaml:"default_policy,omitempty"` // "" (-> same-group) | same-group | deny
	Groups        map[string][]string `yaml:"groups,omitempty"`
	ACLs          []ACLRule           `yaml:"acls,omitempty"`
}

// ACLPeer identifies a peer and its certificate-derived groups for ACL checks.
type ACLPeer struct {
	PeerName string
	Groups   []string
}

// Clone returns a deep copy of a. A nil receiver returns nil.
func (a *ACLConfig) Clone() *ACLConfig {
	if a == nil {
		return nil
	}
	out := &ACLConfig{
		DefaultPolicy: a.DefaultPolicy,
	}
	if len(a.Groups) > 0 {
		out.Groups = make(map[string][]string, len(a.Groups))
		for k, members := range a.Groups {
			out.Groups[k] = append([]string(nil), members...)
		}
	}
	if len(a.ACLs) > 0 {
		out.ACLs = make([]ACLRule, len(a.ACLs))
		for i, r := range a.ACLs {
			out.ACLs[i] = ACLRule{
				Action: r.Action,
				Src:    append([]string(nil), r.Src...),
				Dst:    append([]string(nil), r.Dst...),
			}
		}
	}
	return out
}

// DefaultPolicyValue returns the normalized default policy ("same-group" or "deny").
func (a *ACLConfig) DefaultPolicyValue() string {
	if a == nil {
		return ACLDefaultSameGroup
	}
	dp := strings.ToLower(strings.TrimSpace(a.DefaultPolicy))
	if dp == "" {
		return ACLDefaultSameGroup
	}
	return dp
}

// ParseACLFile strictly parses and validates a standalone _acl.yml file.
// An empty or comment-only file is allowed and returns (nil, nil).
func ParseACLFile(data []byte) (*ACLConfig, error) {
	var cfg ACLConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, fmt.Errorf("parse acl yaml: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, fmt.Errorf("parse acl yaml: multi-document YAML is not allowed")
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse acl yaml: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ValidateACLFile strictly validates a standalone _acl.yml file.
func ValidateACLFile(data []byte) error {
	_, err := ParseACLFile(data)
	return err
}

// Validate validates the ACL configuration syntax and selectors.
func (a *ACLConfig) Validate() error {
	if a == nil {
		return nil
	}
	dp := strings.ToLower(strings.TrimSpace(a.DefaultPolicy))
	switch dp {
	case "", ACLDefaultSameGroup, ACLDefaultDeny:
	default:
		return fmt.Errorf("acl.default_policy must be %q or %q (got %q)", ACLDefaultSameGroup, ACLDefaultDeny, a.DefaultPolicy)
	}

	for groupName, peers := range a.Groups {
		g := strings.TrimSpace(groupName)
		if g == "" || hasWhitespace(g) || strings.Contains(g, ":") {
			return fmt.Errorf("acl.groups: invalid group name %q (must be non-empty without whitespace or ':')", groupName)
		}
		for idx, peerName := range peers {
			p := strings.TrimSpace(peerName)
			if p == "" || hasWhitespace(p) || strings.Contains(p, ":") {
				return fmt.Errorf("acl.groups[%q][%d]: invalid peer name %q (must be non-empty without whitespace or ':')", groupName, idx, peerName)
			}
		}
	}

	for idx, rule := range a.ACLs {
		action := strings.ToLower(strings.TrimSpace(rule.Action))
		if action != "accept" && action != "deny" {
			return fmt.Errorf("acl.acls[%d].action must be \"accept\" or \"deny\" (got %q)", idx, rule.Action)
		}
		if len(rule.Src) == 0 {
			return fmt.Errorf("acl.acls[%d].src must not be empty", idx)
		}
		if len(rule.Dst) == 0 {
			return fmt.Errorf("acl.acls[%d].dst must not be empty", idx)
		}
		for sIdx, src := range rule.Src {
			if _, _, err := parseACLSrcSelector(src); err != nil {
				return fmt.Errorf("acl.acls[%d].src[%d]: %w", idx, sIdx, err)
			}
		}
		for dIdx, dst := range rule.Dst {
			if _, _, _, err := parseACLDstSelector(dst); err != nil {
				return fmt.Errorf("acl.acls[%d].dst[%d]: %w", idx, dIdx, err)
			}
		}
	}
	return nil
}

// AllowCapability evaluates whether src is allowed to access capability cap on dst.
// A nil receiver falls back to same-group certificate matching.
// Precedence: deny > accept > default_policy.
func (a *ACLConfig) AllowCapability(src, dst ACLPeer, cap string) bool {
	if a == nil {
		return hasSharedGroupACL(src.Groups, dst.Groups)
	}
	reqCap := strings.TrimSpace(cap)
	srcEff := a.effectiveGroups(src)
	dstEff := a.effectiveGroups(dst)

	for _, rule := range a.ACLs {
		if !strings.EqualFold(strings.TrimSpace(rule.Action), "deny") {
			continue
		}
		if !a.ruleMatchesSrc(rule, src, srcEff) {
			continue
		}
		for _, dstSel := range rule.Dst {
			if ruleCap, ok := matchACLDstTarget(dstSel, dst, dstEff); ok && aclCapMatches(ruleCap, reqCap) {
				return false
			}
		}
	}

	for _, rule := range a.ACLs {
		if !strings.EqualFold(strings.TrimSpace(rule.Action), "accept") {
			continue
		}
		if !a.ruleMatchesSrc(rule, src, srcEff) {
			continue
		}
		for _, dstSel := range rule.Dst {
			if ruleCap, ok := matchACLDstTarget(dstSel, dst, dstEff); ok && aclCapMatches(ruleCap, reqCap) {
				return true
			}
		}
	}

	if a.DefaultPolicyValue() != ACLDefaultSameGroup {
		return false
	}
	return hasSharedGroupACL(srcEff, dstEff)
}

// AllowInboundConn evaluates whether dst should accept an inbound P2P connection
// from src. A nil receiver falls back to same-group certificate matching.
func (a *ACLConfig) AllowInboundConn(src, dst ACLPeer) bool {
	if a == nil {
		return hasSharedGroupACL(src.Groups, dst.Groups)
	}
	if a.AllowCapability(src, dst, ACLCapControl) || a.AllowCapability(src, dst, ACLCapVPN) {
		return true
	}

	srcEff := a.effectiveGroups(src)
	dstEff := a.effectiveGroups(dst)
	wildcardDenied := a.isWildcardDenied(src, srcEff, dst, dstEff)
	if a.DefaultPolicyValue() == ACLDefaultSameGroup && hasSharedGroupACL(srcEff, dstEff) && !wildcardDenied {
		return true
	}

	for _, rule := range a.ACLs {
		if !strings.EqualFold(strings.TrimSpace(rule.Action), "accept") {
			continue
		}
		if !a.ruleMatchesSrc(rule, src, srcEff) {
			continue
		}
		for _, dstSel := range rule.Dst {
			ruleCap, ok := matchACLDstTarget(dstSel, dst, dstEff)
			if !ok {
				continue
			}
			if ruleCap == ACLCapAll {
				if !wildcardDenied {
					return true
				}
				continue
			}
			if a.AllowCapability(src, dst, ruleCap) {
				return true
			}
		}
	}
	return false
}

func (a *ACLConfig) isWildcardDenied(src ACLPeer, srcEff []string, dst ACLPeer, dstEff []string) bool {
	for _, rule := range a.ACLs {
		if !strings.EqualFold(strings.TrimSpace(rule.Action), "deny") {
			continue
		}
		if !a.ruleMatchesSrc(rule, src, srcEff) {
			continue
		}
		for _, dstSel := range rule.Dst {
			if ruleCap, ok := matchACLDstTarget(dstSel, dst, dstEff); ok && ruleCap == ACLCapAll {
				return true
			}
		}
	}
	return false
}

func (a *ACLConfig) effectiveGroups(peer ACLPeer) []string {
	out := make([]string, 0, len(peer.Groups))
	add := func(g string) {
		g = strings.TrimSpace(g)
		if g == "" {
			return
		}
		for _, existing := range out {
			if strings.EqualFold(existing, g) {
				return
			}
		}
		out = append(out, g)
	}
	for _, g := range peer.Groups {
		add(g)
	}
	if a == nil || len(a.Groups) == 0 {
		return out
	}
	peerName := strings.TrimSpace(peer.PeerName)
	if peerName == "" {
		return out
	}
	for groupName, members := range a.Groups {
		for _, member := range members {
			if strings.EqualFold(strings.TrimSpace(member), peerName) {
				add(groupName)
				break
			}
		}
	}
	return out
}

func (a *ACLConfig) ruleMatchesSrc(rule ACLRule, src ACLPeer, srcEff []string) bool {
	for _, sel := range rule.Src {
		if matchACLSrc(sel, src, srcEff) {
			return true
		}
	}
	return false
}

func matchACLSrc(selector string, peer ACLPeer, effGroups []string) bool {
	kind, name, err := parseACLSrcSelector(selector)
	if err != nil {
		return false
	}
	switch kind {
	case "*":
		return true
	case "peer":
		return strings.EqualFold(strings.TrimSpace(peer.PeerName), name)
	case "group":
		return containsGroupFold(effGroups, name)
	default:
		return false
	}
}

func matchACLDstTarget(selector string, peer ACLPeer, effGroups []string) (string, bool) {
	kind, name, capName, err := parseACLDstSelector(selector)
	if err != nil {
		return "", false
	}
	switch kind {
	case "*":
		return capName, true
	case "peer":
		return capName, strings.EqualFold(strings.TrimSpace(peer.PeerName), name)
	case "group":
		return capName, containsGroupFold(effGroups, name)
	default:
		return "", false
	}
}

func aclCapMatches(ruleCap, reqCap string) bool {
	if ruleCap == ACLCapAll {
		return true
	}
	return strings.EqualFold(ruleCap, reqCap)
}

func parseACLSrcSelector(raw string) (kind, name string, err error) {
	s := strings.TrimSpace(raw)
	if s == "*" {
		return "*", "", nil
	}
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid src selector %q (expected \"*\", \"group:<name>\", or \"peer:<name>\")", raw)
	}
	kind = strings.ToLower(parts[0])
	name = parts[1]
	if kind != "group" && kind != "peer" {
		return "", "", fmt.Errorf("invalid src selector %q: unsupported kind %q", raw, parts[0])
	}
	if name == "" || hasWhitespace(name) || strings.Contains(name, ":") {
		return "", "", fmt.Errorf("invalid src selector %q: name must be non-empty without whitespace or ':'", raw)
	}
	return kind, name, nil
}

func parseACLDstSelector(raw string) (kind, name, capName string, err error) {
	s := strings.TrimSpace(raw)
	if s == "*" {
		return "*", "", ACLCapAll, nil
	}
	if strings.HasPrefix(s, "*:") {
		capName = s[2:]
		if capName == "" || hasWhitespace(capName) {
			return "", "", "", fmt.Errorf("invalid dst selector %q: capability must be non-empty without whitespace", raw)
		}
		return "*", "", capName, nil
	}
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 {
		return "", "", "", fmt.Errorf("invalid dst selector %q (expected \"*\", \"*:<cap>\", \"group:<name>:<cap>\", or \"peer:<name>:<cap>\")", raw)
	}
	kind = strings.ToLower(parts[0])
	name = parts[1]
	capName = parts[2]
	if kind != "group" && kind != "peer" {
		return "", "", "", fmt.Errorf("invalid dst selector %q: unsupported kind %q", raw, parts[0])
	}
	if name == "" || hasWhitespace(name) {
		return "", "", "", fmt.Errorf("invalid dst selector %q: target name must be non-empty without whitespace", raw)
	}
	if capName == "" || hasWhitespace(capName) {
		return "", "", "", fmt.Errorf("invalid dst selector %q: capability must be non-empty without whitespace", raw)
	}
	return kind, name, capName, nil
}

func hasWhitespace(s string) bool {
	return strings.IndexFunc(s, unicode.IsSpace) != -1
}

func containsGroupFold(groups []string, target string) bool {
	for _, g := range groups {
		if strings.EqualFold(strings.TrimSpace(g), target) {
			return true
		}
	}
	return false
}

func hasSharedGroupACL(a, b []string) bool {
	for _, ga := range a {
		ga = strings.TrimSpace(ga)
		if ga == "" {
			continue
		}
		for _, gb := range b {
			gb = strings.TrimSpace(gb)
			if gb == "" {
				continue
			}
			if strings.EqualFold(ga, gb) {
				return true
			}
		}
	}
	return false
}
