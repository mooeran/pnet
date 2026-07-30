package service

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"pnet/internal/netdefgw"

	log "github.com/sirupsen/logrus"
)

var gatewayLookup = netdefgw.DefaultIPv4Gateway

const (
	hostAliasName            = "host.pnet"
	hostAliasRefreshInterval = 30 * time.Second
)

type hostAliasResolver struct {
	mu        sync.RWMutex
	gatewayIP net.IP
	cancel    context.CancelFunc
}

func newHostAliasResolver() *hostAliasResolver {
	return &hostAliasResolver{}
}

func (r *hostAliasResolver) start(ctx context.Context) {
	if r == nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	if ip, err := gatewayLookup(); err == nil {
		r.setCurrentIP(ip)
	} else {
		log.WithError(err).Debug("pnet host.pnet initial gateway lookup failed")
	}
	go r.refreshLoop(ctx)
}

func (r *hostAliasResolver) close() {
	if r == nil || r.cancel == nil {
		return
	}
	r.cancel()
}

func (r *hostAliasResolver) refreshLoop(ctx context.Context) {
	ticker := time.NewTicker(hostAliasRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ip, err := gatewayLookup()
			if err != nil {
				log.WithError(err).Debug("pnet host.pnet gateway refresh failed")
				continue
			}
			r.setCurrentIP(ip)
		}
	}
}

func (r *hostAliasResolver) setCurrentIP(ip net.IP) {
	if ip == nil {
		return
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return
	}
	r.mu.Lock()
	if r.gatewayIP == nil || !r.gatewayIP.Equal(ip4) {
		log.WithField("gateway_ip", ip4.String()).Debug("pnet host.pnet gateway updated")
	}
	r.gatewayIP = ip4
	r.mu.Unlock()
}

func normalizeHostAlias(host string) string {
	host = strings.TrimSpace(host)
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}

func (r *hostAliasResolver) matchesHost(host string) bool {
	return normalizeHostAlias(host) == hostAliasName
}

func (r *hostAliasResolver) currentIP() (net.IP, error) {
	if r == nil {
		return nil, fmt.Errorf("host.pnet resolver is not available")
	}
	r.mu.RLock()
	ip := r.gatewayIP
	r.mu.RUnlock()
	if ip != nil {
		return ip, nil
	}
	gw, err := gatewayLookup()
	if err != nil {
		return nil, fmt.Errorf("host.pnet gateway address is not available: %w", err)
	}
	r.setCurrentIP(gw)
	return gw, nil
}

func (r *hostAliasResolver) RewriteHostPort(hostport string) (string, error) {
	if r == nil {
		return hostport, nil
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		if r.matchesHost(hostport) {
			ip, err := r.currentIP()
			if err != nil {
				return "", err
			}
			return ip.String(), nil
		}
		return hostport, nil
	}
	if !r.matchesHost(host) {
		return hostport, nil
	}
	ip, err := r.currentIP()
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(ip.String(), port), nil
}

func (rt *nodeRuntime) rewriteHostPort(hostport string) (string, error) {
	if rt == nil || rt.hostAlias == nil {
		return hostport, nil
	}
	return rt.hostAlias.RewriteHostPort(hostport)
}
