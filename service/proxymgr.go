package service

// proxyManager centralises the lifecycle of the four outbound/forwarding
// services (ftun, socks5, http, sni).  It supports hot-reload: Update stops
// all currently running services and starts fresh ones from the supplied
// config.  This enables the center to push new proxy/ftun configuration to a
// node without requiring a restart.

import (
	"context"
	"fmt"
	"sync"

	"pnet/config"

	log "github.com/sirupsen/logrus"
)

// proxyManager holds the running instances of all proxy service types.
type proxyManager struct {
	ctx         context.Context
	runtime     *nodeRuntime
	nodeKeyFile string
	mu          sync.Mutex
	currentCfg  *config.Config

	ftun    *ftunService
	socks   socksListeners
	http    *httpProxyService
	reverse *reverseProxyService
	sni     *sniProxyService
	ssh     *sshService
	httptun *httpTunService
	vpn     *vpnService
}

func newProxyManager(ctx context.Context, runtime *nodeRuntime, nodeKeyFile string) *proxyManager {
	return &proxyManager{ctx: ctx, runtime: runtime, nodeKeyFile: nodeKeyFile}
}

// Update stops all running proxy services and starts fresh ones from cfg.
// If any service fails to start, all are stopped and the error is returned.
// Safe to call concurrently and from goroutines.
func (m *proxyManager) Update(cfg *config.Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	previousCfg := cloneProxyConfig(m.currentCfg)
	m.stopLocked()

	if err := m.startLocked(cfg); err != nil {
		if previousCfg != nil {
			if restoreErr := m.startLocked(previousCfg); restoreErr != nil {
				m.currentCfg = nil
				return fmt.Errorf("%w; rollback failed: %v", err, restoreErr)
			}
			m.currentCfg = previousCfg
			log.WithError(err).Warn("pnet proxy reload failed, restored previous services")
		} else {
			m.currentCfg = nil
		}
		return err
	}
	m.currentCfg = cloneProxyConfig(cfg)
	log.WithFields(log.Fields{
		"ftun_count":    len(cfg.Ftun),
		"socks5":        cfg.Socks5.Enabled,
		"http_proxy":    cfg.Http.Enabled,
		"reverse_proxy": cfg.Reverse.Enabled,
		"sni_proxy":     cfg.Sni.Enabled,
		"ssh":           cfg.SshService.Enabled,
		"httptun":       cfg.HttpTun.Enabled,
		"vpn":           cfg.Vpn.Enabled,
	}).Info("pnet proxy services reloaded")
	return nil
}

// Close stops all running proxy services. Called on shutdown.
func (m *proxyManager) RefreshVPNExcludes() {
	m.mu.Lock()
	vpnSvc := m.vpn
	m.mu.Unlock()
	if vpnSvc != nil {
		vpnSvc.refreshRegistryExcludes()
	}
}

func (m *proxyManager) EnforceVPNAuthorizer() {
	if m == nil {
		return
	}
	m.mu.Lock()
	vpnSvc := m.vpn
	m.mu.Unlock()
	if vpnSvc != nil {
		vpnSvc.enforceAuthorizer()
	}
}

func (m *proxyManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}

// stopLocked stops all services; must be called with m.mu held.
func (m *proxyManager) stopLocked() {
	m.ftun.close()
	m.socks.close()
	m.http.close()
	m.reverse.close()
	m.sni.close()
	m.ssh.close()
	m.httptun.close()
	m.vpn.close()
	m.ftun = nil
	m.socks = nil
	m.http = nil
	m.reverse = nil
	m.sni = nil
	m.ssh = nil
	m.httptun = nil
	m.vpn = nil
}

func (m *proxyManager) startLocked(cfg *config.Config) error {
	if cfg == nil {
		cfg = &config.Config{}
	}

	ftunSvc, err := startFtun(m.ctx, cfg.Ftun, m.runtime)
	if err != nil {
		return fmt.Errorf("proxy reload ftun: %w", err)
	}
	socksSvc, err := startSocksListeners(m.ctx, cfg.Socks5, m.runtime)
	if err != nil {
		ftunSvc.close()
		return fmt.Errorf("proxy reload socks5: %w", err)
	}
	httpSvc, err := startHttpProxy(m.ctx, cfg.Http, m.runtime)
	if err != nil {
		ftunSvc.close()
		socksSvc.close()
		return fmt.Errorf("proxy reload http: %w", err)
	}
	reverseSvc, err := startReverseProxy(m.ctx, cfg.Reverse, m.runtime)
	if err != nil {
		ftunSvc.close()
		socksSvc.close()
		httpSvc.close()
		return fmt.Errorf("proxy reload reverse_proxy: %w", err)
	}
	sniSvc, err := startSniProxy(m.ctx, cfg.Sni, m.runtime)
	if err != nil {
		ftunSvc.close()
		socksSvc.close()
		httpSvc.close()
		reverseSvc.close()
		return fmt.Errorf("proxy reload sni: %w", err)
	}
	sshSvc, err := startSshService(cfg.SshService, m.nodeKeyFile)
	if err != nil {
		ftunSvc.close()
		socksSvc.close()
		httpSvc.close()
		reverseSvc.close()
		sniSvc.close()
		return fmt.Errorf("proxy reload ssh_service: %w", err)
	}
	vpnSvc, err := startVpn(m.ctx, cfg.Vpn, cfg.P2P, m.runtime)
	if err != nil {
		ftunSvc.close()
		socksSvc.close()
		httpSvc.close()
		reverseSvc.close()
		sniSvc.close()
		sshSvc.close()
		return fmt.Errorf("proxy reload vpn: %w", err)
	}
	httptunSvc, err := startHttpTun(m.ctx, cfg.HttpTun)
	if err != nil {
		ftunSvc.close()
		socksSvc.close()
		httpSvc.close()
		reverseSvc.close()
		sniSvc.close()
		sshSvc.close()
		vpnSvc.close()
		return fmt.Errorf("proxy reload httptun: %w", err)
	}

	m.ftun = ftunSvc
	m.socks = socksSvc
	m.http = httpSvc
	m.reverse = reverseSvc
	m.sni = sniSvc
	m.ssh = sshSvc
	m.httptun = httptunSvc
	m.vpn = vpnSvc
	return nil
}

func cloneProxyConfig(cfg *config.Config) *config.Config {
	if cfg == nil {
		return nil
	}
	cloned := *cfg
	cloned.Socks5.Listeners = append([]config.SocksListenerConfig(nil), cfg.Socks5.Listeners...)
	cloned.P2P = cfg.P2P
	cloned.P2P.BootAddrs = append([]string(nil), cfg.P2P.BootAddrs...)
	cloned.P2P.CAFiles = append([]string(nil), cfg.P2P.CAFiles...)
	cloned.P2P.ListenAddrs = append([]string(nil), cfg.P2P.ListenAddrs...)
	cloned.P2P.ExternalAddrs = append([]string(nil), cfg.P2P.ExternalAddrs...)
	cloned.P2P.RelayPeerNames = append([]string(nil), cfg.P2P.RelayPeerNames...)
	if cfg.P2P.Obfs != nil {
		obfs := *cfg.P2P.Obfs
		cloned.P2P.Obfs = &obfs
	}
	cloned.P2P.Policy = cfg.P2P.Policy
	cloned.P2P.Policy.DeniedPeerNames = append([]string(nil), cfg.P2P.Policy.DeniedPeerNames...)
	cloned.P2P.Policy.DeniedGroups = append([]string(nil), cfg.P2P.Policy.DeniedGroups...)
	cloned.P2P.Policy.CRLFiles = append([]string(nil), cfg.P2P.Policy.CRLFiles...)
	cloned.Resources = append([]config.ResourceConfig(nil), cfg.Resources...)
	cloned.Ftun = append([]config.FtunConfig(nil), cfg.Ftun...)
	cloned.Reverse = cfg.Reverse
	if len(cfg.Reverse.Routes) > 0 {
		cloned.Reverse.Routes = make(map[string][]config.ReverseRouteConfig, len(cfg.Reverse.Routes))
		for host, routes := range cfg.Reverse.Routes {
			clonedRoutes := make([]config.ReverseRouteConfig, len(routes))
			for i, route := range routes {
				clonedRoutes[i] = route
				clonedRoutes[i].Backends = append([]string(nil), route.Backends...)
				clonedRoutes[i].RemoveHeaders = append([]string(nil), route.RemoveHeaders...)
				clonedRoutes[i].OverHeaders = append([]string(nil), route.OverHeaders...)
			}
			cloned.Reverse.Routes[host] = clonedRoutes
		}
	}
	cloned.Sni = cfg.Sni
	cloned.Sni.Routes = append([]config.SniRouteConfig(nil), cfg.Sni.Routes...)
	cloned.SshService = cfg.SshService
	cloned.HttpTun = cfg.HttpTun
	cloned.HttpTun.Server = cfg.HttpTun.Server
	cloned.HttpTun.Server.AllowTargets = append([]string(nil), cfg.HttpTun.Server.AllowTargets...)
	cloned.HttpTun.Clients = append([]config.HttpTunClientEntry(nil), cfg.HttpTun.Clients...)
	for i, client := range cfg.HttpTun.Clients {
		cloned.HttpTun.Clients[i].EdgeIPs = append([]string(nil), client.EdgeIPs...)
	}
	cloned.Vpn = cfg.Vpn
	if cfg.Vpn.AutoExcludeP2P != nil {
		v := *cfg.Vpn.AutoExcludeP2P
		cloned.Vpn.AutoExcludeP2P = &v
	}
	if cfg.Vpn.PolicyRouting != nil {
		v := *cfg.Vpn.PolicyRouting
		cloned.Vpn.PolicyRouting = &v
	}
	if cfg.Vpn.IptablesP2pMark != nil {
		v := *cfg.Vpn.IptablesP2pMark
		cloned.Vpn.IptablesP2pMark = &v
	}
	if cfg.Vpn.RegistryExcludeRefresh != nil {
		v := *cfg.Vpn.RegistryExcludeRefresh
		cloned.Vpn.RegistryExcludeRefresh = &v
	}
	cloned.Vpn.Routes = append([]string(nil), cfg.Vpn.Routes...)
	cloned.Vpn.ExcludeRoutes = append([]string(nil), cfg.Vpn.ExcludeRoutes...)
	cloned.Vpn.AllowedPeerNames = append([]string(nil), cfg.Vpn.AllowedPeerNames...)
	cloned.SshService.HostKeys = append([]string(nil), cfg.SshService.HostKeys...)
	if len(cfg.SshService.Users) > 0 {
		cloned.SshService.Users = make([]config.SshAuthUserConfig, len(cfg.SshService.Users))
		for i, user := range cfg.SshService.Users {
			cloned.SshService.Users[i] = user
			cloned.SshService.Users[i].AuthKeys = append([]string(nil), user.AuthKeys...)
		}
	}
	return &cloned
}
