package service

import (
	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	rcmgr "github.com/libp2p/go-libp2p/p2p/host/resource-manager"
	log "github.com/sirupsen/logrus"
)

type resourceLimitTraceReporter struct {
	limits map[string]rcmgr.Limit
}

func newResourceLimitTraceReporter() *resourceLimitTraceReporter {
	return &resourceLimitTraceReporter{limits: make(map[string]rcmgr.Limit)}
}

func (r *resourceLimitTraceReporter) ConsumeEvent(evt rcmgr.TraceEvt) {
	switch evt.Type {
	case rcmgr.TraceCreateScopeEvt:
		if limit, ok := evt.Limit.(rcmgr.Limit); ok {
			r.limits[evt.Name] = limit
		}
		return
	case rcmgr.TraceDestroyScopeEvt:
		delete(r.limits, evt.Name)
		return
	case rcmgr.TraceBlockReserveMemoryEvt, rcmgr.TraceBlockAddStreamEvt:
	default:
		return
	}

	fields := log.Fields{
		"event_type":         evt.Type,
		"resource_scope":     evt.Name,
		"memory_bytes":       evt.Memory,
		"requested_bytes":    evt.Delta,
		"streams_inbound":    evt.StreamsIn,
		"streams_outbound":   evt.StreamsOut,
		"requested_inbound":  evt.DeltaIn,
		"requested_outbound": evt.DeltaOut,
	}
	if limit := r.limits[evt.Name]; limit != nil {
		fields["memory_limit_bytes"] = limit.GetMemoryLimit()
		fields["streams_inbound_limit"] = limit.GetStreamLimit(libp2pnetwork.DirInbound)
		fields["streams_outbound_limit"] = limit.GetStreamLimit(libp2pnetwork.DirOutbound)
		fields["streams_total_limit"] = limit.GetStreamTotalLimit()
	}
	log.WithFields(fields).Warn("libp2p resource limit blocked")
}
