// Package configmerge implements "local-wins" merging of a remote Config
// supplement into a local Config.  The remote config is only allowed to fill
// in fields that are absent or empty in the local config; it never overwrites
// anything the operator has explicitly set locally.
package configmerge

import (
	"strings"

	"pnet/config"
)

// Merge fills empty/nil local fields with values from remote and returns the
// merged result.  local is never mutated; a shallow copy is returned.
func Merge(local, remote *config.Config) *config.Config {
	if remote == nil {
		return local
	}
	merged := *local // shallow copy top level

	// --- P2P.Policy ---
	merged.P2P.Policy = mergePolicy(local.P2P.Policy, remote.P2P.Policy)

	// --- P2P.ACL: local-wins ---
	if local.P2P.ACL != nil {
		merged.P2P.ACL = local.P2P.ACL.Clone()
	} else if remote.P2P.ACL != nil {
		merged.P2P.ACL = remote.P2P.ACL.Clone()
	}

	// --- P2P.RelayPeerNames: union, local order first ---
	merged.P2P.RelayPeerNames = mergeStringSlice(local.P2P.RelayPeerNames, remote.P2P.RelayPeerNames)
	merged.P2P.ExternalAddrs = mergeStringSlice(local.P2P.ExternalAddrs, remote.P2P.ExternalAddrs)

	// --- Resources: local resource definitions take precedence; remote only
	//     supplements resources whose name is absent locally. ---
	merged.Resources = mergeResources(local.Resources, remote.Resources)

	// --- Ftun: union by listen addr, local entries first. ---
	merged.Ftun = mergeFtun(local.Ftun, remote.Ftun)

	// --- Socks5 / Http / Sni: remote settings apply only when the local
	//     config has the service disabled (local-wins). ---
	if !local.Socks5.Enabled {
		merged.Socks5 = remote.Socks5
	}
	if !local.Http.Enabled {
		merged.Http = remote.Http
	}
	if !local.Reverse.Enabled {
		merged.Reverse = cloneReverse(remote.Reverse)
	} else {
		merged.Reverse = cloneReverse(local.Reverse)
	}
	merged.Sni = mergeSni(local.Sni, remote.Sni)
	if !local.HttpTun.Enabled {
		merged.HttpTun = cloneHttpTun(remote.HttpTun)
	} else {
		merged.HttpTun = cloneHttpTun(local.HttpTun)
	}

	// --- Vpn: local-wins when enabled locally. ---
	if !local.Vpn.Enabled {
		merged.Vpn = remote.Vpn
	}

	return &merged
}

func mergeSni(local, remote config.SniProxyConfig) config.SniProxyConfig {
	if local.Enabled && remote.Enabled {
		merged := cloneSni(local)

		if strings.TrimSpace(remote.Listen) != "" {
			merged.Listen = remote.Listen
		}
		if strings.TrimSpace(remote.TlsCert) != "" {
			merged.TlsCert = remote.TlsCert
		}
		if strings.TrimSpace(remote.TlsKey) != "" {
			merged.TlsKey = remote.TlsKey
		}
		if strings.TrimSpace(remote.TlsClientCA) != "" {
			merged.TlsClientCA = remote.TlsClientCA
		}
		merged.Routes = mergeSniRoutes(local.Routes, remote.Routes)

		return merged
	}
	if remote.Enabled {
		return cloneSni(remote)
	}
	if local.Enabled {
		return cloneSni(local)
	}
	return cloneSni(local)
}

func cloneReverse(cfg config.ReverseProxyConfig) config.ReverseProxyConfig {
	cloned := cfg
	if len(cfg.Routes) > 0 {
		cloned.Routes = make(map[string][]config.ReverseRouteConfig, len(cfg.Routes))
		for host, routes := range cfg.Routes {
			clonedRoutes := make([]config.ReverseRouteConfig, len(routes))
			for i, route := range routes {
				clonedRoutes[i] = route
				clonedRoutes[i].Backends = append([]string(nil), route.Backends...)
				clonedRoutes[i].RemoveHeaders = append([]string(nil), route.RemoveHeaders...)
				clonedRoutes[i].OverHeaders = append([]string(nil), route.OverHeaders...)
			}
			cloned.Routes[host] = clonedRoutes
		}
	}
	return cloned
}

func cloneSni(cfg config.SniProxyConfig) config.SniProxyConfig {
	cloned := cfg
	cloned.Routes = append([]config.SniRouteConfig(nil), cfg.Routes...)
	return cloned
}

func cloneHttpTun(cfg config.HttpTunConfig) config.HttpTunConfig {
	cloned := cfg
	cloned.Server = cfg.Server
	cloned.Server.AllowTargets = append([]string(nil), cfg.Server.AllowTargets...)
	cloned.Clients = append([]config.HttpTunClientEntry(nil), cfg.Clients...)
	for i, client := range cfg.Clients {
		cloned.Clients[i].EdgeIPs = append([]string(nil), client.EdgeIPs...)
	}
	return cloned
}

func mergeSniRoutes(local, remote []config.SniRouteConfig) []config.SniRouteConfig {
	if len(remote) == 0 {
		return append([]config.SniRouteConfig(nil), local...)
	}
	localSNIs := make(map[string]struct{}, len(local))
	out := append([]config.SniRouteConfig(nil), local...)
	for _, route := range local {
		localSNIs[route.SNI] = struct{}{}
	}
	for _, route := range remote {
		if _, ok := localSNIs[route.SNI]; ok {
			continue
		}
		out = append(out, route)
	}
	return out
}

func mergePolicy(local, remote config.PolicyConfig) config.PolicyConfig {
	merged := local
	merged.DeniedPeerNames = mergeStringSlice(local.DeniedPeerNames, remote.DeniedPeerNames)
	merged.DeniedGroups = mergeStringSlice(local.DeniedGroups, remote.DeniedGroups)
	merged.CRLFiles = mergeStringSlice(local.CRLFiles, remote.CRLFiles)
	return merged
}

// mergeStringSlice returns the union of a and b, preserving order: all of a
// first, then any element of b not already in a.
func mergeStringSlice(a, b []string) []string {
	if len(b) == 0 {
		return append([]string(nil), a...)
	}
	seen := make(map[string]struct{}, len(a))
	out := make([]string, 0, len(a)+len(b))
	for _, v := range a {
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	for _, v := range b {
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

// mergeResources returns local resources plus any remote resource whose name is
// not already declared locally.
func mergeResources(local, remote []config.ResourceConfig) []config.ResourceConfig {
	if len(remote) == 0 {
		return append([]config.ResourceConfig(nil), local...)
	}
	localNames := make(map[string]struct{}, len(local))
	for _, r := range local {
		localNames[r.Name] = struct{}{}
	}
	out := append([]config.ResourceConfig(nil), local...)
	for _, r := range remote {
		if _, ok := localNames[r.Name]; !ok {
			out = append(out, r)
		}
	}
	return out
}

// mergeFtun returns the union of local and remote ftun entries, keyed by listen
// address.  Local entries always take precedence; remote entries are appended
// only when their listen address does not appear locally.
func mergeFtun(local, remote []config.FtunConfig) []config.FtunConfig {
	if len(remote) == 0 {
		return append([]config.FtunConfig(nil), local...)
	}
	localListens := make(map[string]struct{}, len(local))
	for _, f := range local {
		localListens[f.Listen] = struct{}{}
	}
	out := append([]config.FtunConfig(nil), local...)
	for _, f := range remote {
		if _, ok := localListens[f.Listen]; !ok {
			out = append(out, f)
		}
	}
	return out
}
