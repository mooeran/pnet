// Package relaysvc wraps the libp2p circuit-v2 relay with the permissive
// default resource limits defined by the pnet execution plan:
// "do not become a bandwidth bottleneck by default".
package relaysvc

import (
	"fmt"
	"time"

	"pnet/config"

	libp2phost "github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	pbv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/pb"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	log "github.com/sirupsen/logrus"
)

const (
	defaultReservationTTL  = 24 * time.Hour
	defaultMaxReservations = 1024
	defaultMaxCircuits     = 512
	defaultMaxReservPerIP  = 64
	defaultMaxReservPerASN = 256
	defaultBufferSize      = 32768
	defaultDurationLimit   = 240 * time.Hour
	defaultDataLimitMiB    = 100 * 1024 // 100 GiB
)

// Start creates and starts a circuit-v2 relay on the given host using the
// permissive defaults from cfg. If cfg.RelayService.Enabled is false, it
// returns nil without error.
func Start(host libp2phost.Host, cfg config.RelayServiceConfig) (*relayv2.Relay, error) {
	return StartWithACL(host, cfg, nil)
}

// StartWithACL creates and starts a circuit-v2 relay with an optional ACLFilter
// enforced on both reservation and circuit-connect requests.
func StartWithACL(host libp2phost.Host, cfg config.RelayServiceConfig, acl relayv2.ACLFilter) (*relayv2.Relay, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	res := buildResources(cfg)
	host.Network().Notify(&network.NotifyBundle{
		DisconnectedF: func(net network.Network, conn network.Conn) {
			if !isRelayConn(net, conn) {
				return
			}
			fields := relayConnLogFields(net, conn)
			fields["connectedness_after"] = net.Connectedness(conn.RemotePeer()).String()
			log.WithFields(fields).Warn("pnet relay connection disconnected")
		},
	})
	opts := []relayv2.Option{
		relayv2.WithResources(res),
		relayv2.WithMetricsTracer(relayLogTracer{}),
	}
	if acl != nil {
		opts = append(opts, relayv2.WithACL(acl))
	}
	r, err := relayv2.New(host, opts...)
	if err != nil {
		return nil, fmt.Errorf("start relay service: %w", err)
	}
	return r, nil
}

type relayLogTracer struct{}

func (relayLogTracer) RelayStatus(enabled bool) {
	log.WithField("enabled", enabled).Info("pnet relay service status changed")
}

func (relayLogTracer) ConnectionOpened() {
	log.Info("pnet relay connection opened")
}

func (relayLogTracer) ConnectionClosed(d time.Duration) {
	log.WithField("duration", d).Warn("pnet relay connection closed")
}

func (relayLogTracer) ConnectionRequestHandled(status pbv2.Status) {
	entry := log.WithFields(log.Fields{
		"status":      status.String(),
		"status_code": int(status),
	})
	if status == pbv2.Status_OK {
		entry.Info("pnet relay connection request handled")
		return
	}
	entry.Warn("pnet relay connection request rejected")
}

func (relayLogTracer) ReservationAllowed(isRenewal bool) {
	log.WithField("renewal", isRenewal).Info("pnet relay reservation allowed")
}

func (relayLogTracer) ReservationClosed(cnt int) {
	log.WithField("count", cnt).Warn("pnet relay reservation closed")
}

func (relayLogTracer) ReservationRequestHandled(status pbv2.Status) {
	entry := log.WithFields(log.Fields{
		"status":      status.String(),
		"status_code": int(status),
	})
	if status == pbv2.Status_OK {
		entry.Info("pnet relay reservation request handled")
		return
	}
	entry.Warn("pnet relay reservation request rejected")
}

func (relayLogTracer) BytesTransferred(cnt int) {}

func isRelayConn(net network.Network, conn network.Conn) bool {
	stat := conn.Stat()
	if stat.Limited {
		return true
	}
	if conn.ConnState().Transport == "p2p-circuit" {
		return true
	}
	return net.Connectedness(conn.RemotePeer()) == network.Limited
}

func relayConnLogFields(net network.Network, conn network.Conn) log.Fields {
	stat := conn.Stat()
	return log.Fields{
		"conn_id":       conn.ID(),
		"remote_peer":   conn.RemotePeer().String(),
		"remote_addr":   conn.RemoteMultiaddr().String(),
		"local_addr":    conn.LocalMultiaddr().String(),
		"direction":     stat.Direction.String(),
		"opened_at":     stat.Opened,
		"num_streams":   conn.Stat().NumStreams,
		"limited":       stat.Limited,
		"transport":     conn.ConnState().Transport,
		"security":      conn.ConnState().Security,
		"muxer":         conn.ConnState().StreamMultiplexer,
		"connectedness": net.Connectedness(conn.RemotePeer()).String(),
		"early_muxer":   conn.ConnState().UsedEarlyMuxerNegotiation,
	}
}

func buildResources(cfg config.RelayServiceConfig) relayv2.Resources {
	res := relayv2.Resources{
		ReservationTTL:        orDuration(parseDuration(cfg.ReservationTTL), defaultReservationTTL),
		MaxReservations:       orInt(cfg.MaxReservations, defaultMaxReservations),
		MaxCircuits:           orInt(cfg.MaxCircuits, defaultMaxCircuits),
		MaxReservationsPerIP:  orInt(cfg.MaxReservPerIP, defaultMaxReservPerIP),
		MaxReservationsPerASN: orInt(cfg.MaxReservPerASN, defaultMaxReservPerASN),
		BufferSize:            orInt(cfg.BufferSize, defaultBufferSize),
		Limit: &relayv2.RelayLimit{
			Duration: orDuration(parseDuration(cfg.DurationLimit), defaultDurationLimit),
			Data:     orInt64(cfg.DataLimitMiB*1024*1024, int64(defaultDataLimitMiB)*1024*1024),
		},
	}
	return res
}

func parseDuration(s string) time.Duration {
	if s == "" {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0
	}
	return d
}

func orDuration(v, def time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return def
}

func orInt(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

func orInt64(v, def int64) int64 {
	if v > 0 {
		return v
	}
	return def
}
