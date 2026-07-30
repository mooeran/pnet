//go:build linux

package vpn

import (
	"fmt"
	"os/exec"
	"syscall"

	"github.com/vishvananda/netlink"
)

const (
	DefaultP2PRoutingTable = 2022
	DefaultP2PFwMark       = 0x504e54
)

// PolicyState keeps libp2p traffic on the pre-VPN default path via fwmark policy routing.
type PolicyState struct {
	Table    int
	FwMark   uint32
	rules    []netlink.Rule
	routes   []netlink.Route
	iptables bool
	tunName  string
}

func DefaultFwMark(cfgMark uint32) uint32 {
	if cfgMark != 0 {
		return cfgMark
	}
	return DefaultP2PFwMark
}

func DefaultRoutingTable(cfgTable int) int {
	if cfgTable > 0 && cfgTable < 255 {
		return cfgTable
	}
	return DefaultP2PRoutingTable
}

// SetupP2PPolicyRouting copies the current default IPv4 path into table and adds
// an ip rule sending marked packets there.
func SetupP2PPolicyRouting(mark uint32, table int, tunName string, useIptables bool) (*PolicyState, error) {
	if mark == 0 {
		mark = DefaultP2PFwMark
	}
	if table <= 0 {
		table = DefaultP2PRoutingTable
	}
	ps := &PolicyState{Table: table, FwMark: mark, tunName: tunName}
	mainRoutes, err := netlink.RouteList(nil, syscall.AF_INET)
	if err != nil {
		return nil, err
	}
	var copied bool
	for _, r := range mainRoutes {
		if r.Dst != nil && r.Dst.String() != "0.0.0.0/0" {
			continue
		}
		clone := r
		clone.Table = table
		if err := netlink.RouteAdd(&clone); err != nil && !routeExists(err) {
			ps.teardownLocked()
			return nil, fmt.Errorf("policy route table %d: %w", table, err)
		}
		ps.routes = append(ps.routes, clone)
		copied = true
	}
	if !copied {
		return nil, fmt.Errorf("policy routing: no default IPv4 route to copy")
	}
	rule := netlink.NewRule()
	rule.Mark = mark
	mask := ^uint32(0)
	rule.Mask = &mask
	rule.Table = table
	rule.Priority = 50
	if err := netlink.RuleAdd(rule); err != nil && !routeExists(err) {
		ps.teardownLocked()
		return nil, fmt.Errorf("policy rule: %w", err)
	}
	ps.rules = append(ps.rules, *rule)

	if useIptables && tunName != "" {
		if err := installP2PIptablesMark(mark, tunName); err != nil {
			ps.teardownLocked()
			return nil, err
		}
		ps.iptables = true
	}
	return ps, nil
}

func (ps *PolicyState) Teardown() {
	if ps == nil {
		return
	}
	ps.teardownLocked()
}

func (ps *PolicyState) teardownLocked() {
	if ps.iptables {
		removeP2PIptablesMark(ps.FwMark, ps.tunName)
		ps.iptables = false
	}
	for i := len(ps.rules) - 1; i >= 0; i-- {
		_ = netlink.RuleDel(&ps.rules[i])
	}
	ps.rules = nil
	for i := len(ps.routes) - 1; i >= 0; i-- {
		_ = netlink.RouteDel(&ps.routes[i])
	}
	ps.routes = nil
}

func installP2PIptablesMark(mark uint32, tunName string) error {
	markStr := fmt.Sprintf("0x%x", mark)
	skip := execRuleCheck("mangle", "-A", "OUTPUT", "-o", tunName, "-j", "RETURN")
	if skip != nil {
		if err := execRuleAdd("mangle", "-A", "OUTPUT", "-o", tunName, "-j", "RETURN"); err != nil {
			return err
		}
	}
	tcp := execRuleCheck("mangle", "-A", "OUTPUT", "-p", "tcp", "-m", "mark", "--mark", "0", "-j", "MARK", "--set-mark", markStr)
	if tcp != nil {
		if err := execRuleAdd("mangle", "-A", "OUTPUT", "-p", "tcp", "-m", "mark", "--mark", "0", "-j", "MARK", "--set-mark", markStr); err != nil {
			return err
		}
	}
	udp := execRuleCheck("mangle", "-A", "OUTPUT", "-p", "udp", "-m", "mark", "--mark", "0", "-j", "MARK", "--set-mark", markStr)
	if udp != nil {
		if err := execRuleAdd("mangle", "-A", "OUTPUT", "-p", "udp", "-m", "mark", "--mark", "0", "-j", "MARK", "--set-mark", markStr); err != nil {
			return err
		}
	}
	return nil
}

func removeP2PIptablesMark(mark uint32, tunName string) {
	markStr := fmt.Sprintf("0x%x", mark)
	_ = execRuleDel("mangle", "-D", "OUTPUT", "-o", tunName, "-j", "RETURN")
	_ = execRuleDel("mangle", "-D", "OUTPUT", "-p", "tcp", "-m", "mark", "--mark", "0", "-j", "MARK", "--set-mark", markStr)
	_ = execRuleDel("mangle", "-D", "OUTPUT", "-p", "udp", "-m", "mark", "--mark", "0", "-j", "MARK", "--set-mark", markStr)
}

func execRuleCheck(table string, args ...string) error {
	cmd := append([]string{"-t", table, "-C"}, args...)
	return execIptables(cmd...)
}

func execRuleAdd(table string, args ...string) error {
	cmd := append([]string{"-t", table, "-A"}, args...)
	return execIptables(cmd...)
}

func execRuleDel(table string, args ...string) error {
	cmd := append([]string{"-t", table, "-D"}, args...)
	return execIptables(cmd...)
}

func execIptables(args ...string) error {
	return exec.Command("iptables", args...).Run()
}
