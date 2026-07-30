package service

import (
	"testing"

	rcmgr "github.com/libp2p/go-libp2p/p2p/host/resource-manager"
)

func TestTunnelResourceMemoryLimit(t *testing.T) {
	tests := []struct {
		name        string
		streamLimit int
		want        int64
	}{
		{name: "minimum", streamLimit: 64, want: 128 << 20},
		{name: "scales above minimum", streamLimit: 65, want: 130 << 20},
		{name: "default stream budget", streamLimit: 1024, want: 2 << 30},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tunnelResourceMemoryLimit(tt.streamLimit); got != tt.want {
				t.Fatalf("tunnelResourceMemoryLimit(%d) = %d, want %d", tt.streamLimit, got, tt.want)
			}
		})
	}
}

func TestRaisePeerStreamLimits(t *testing.T) {
	limits := rcmgr.ScalingLimitConfig{
		PeerBaseLimit: rcmgr.BaseLimit{
			StreamsInbound:  256,
			StreamsOutbound: 512,
			Streams:         512,
			Memory:          64 << 20,
		},
	}

	raisePeerStreamLimits(&limits, 1024)

	if got := limits.PeerBaseLimit.StreamsInbound; got != 1024 {
		t.Fatalf("StreamsInbound = %d, want 1024", got)
	}
	if got := limits.PeerBaseLimit.StreamsOutbound; got != 1024 {
		t.Fatalf("StreamsOutbound = %d, want 1024", got)
	}
	if got := limits.PeerBaseLimit.Streams; got != 2048 {
		t.Fatalf("Streams = %d, want 2048", got)
	}
	if got := limits.PeerBaseLimit.Memory; got != 64<<20 {
		t.Fatalf("Memory = %d, want %d", got, 64<<20)
	}
}

func TestRaisePeerStreamLimitsDoesNotLowerDefaults(t *testing.T) {
	limits := rcmgr.ScalingLimitConfig{
		PeerBaseLimit: rcmgr.BaseLimit{
			StreamsInbound:  256,
			StreamsOutbound: 512,
			Streams:         512,
		},
	}

	raisePeerStreamLimits(&limits, 64)

	if got := limits.PeerBaseLimit.StreamsInbound; got != 256 {
		t.Fatalf("StreamsInbound = %d, want 256", got)
	}
	if got := limits.PeerBaseLimit.StreamsOutbound; got != 512 {
		t.Fatalf("StreamsOutbound = %d, want 512", got)
	}
	if got := limits.PeerBaseLimit.Streams; got != 512 {
		t.Fatalf("Streams = %d, want 512", got)
	}
}

func TestRaiseSystemStreamLimits(t *testing.T) {
	limits := rcmgr.ScalingLimitConfig{
		SystemBaseLimit: rcmgr.BaseLimit{
			StreamsInbound:  1024,
			StreamsOutbound: 2048,
			Streams:         2048,
		},
	}

	raiseSystemStreamLimits(&limits, 4096)

	if got := limits.SystemBaseLimit.StreamsInbound; got != 4096 {
		t.Fatalf("StreamsInbound = %d, want 4096", got)
	}
	if got := limits.SystemBaseLimit.StreamsOutbound; got != 4096 {
		t.Fatalf("StreamsOutbound = %d, want 4096", got)
	}
	if got := limits.SystemBaseLimit.Streams; got != 8192 {
		t.Fatalf("Streams = %d, want 8192", got)
	}
}

func TestRaiseSystemStreamLimitsDisabled(t *testing.T) {
	limits := rcmgr.ScalingLimitConfig{
		SystemBaseLimit: rcmgr.BaseLimit{StreamsInbound: 1024, StreamsOutbound: 2048, Streams: 2048},
	}

	raiseSystemStreamLimits(&limits, 0)

	if got := limits.SystemBaseLimit.StreamsInbound; got != 1024 {
		t.Fatalf("StreamsInbound = %d, want 1024", got)
	}
	if got := limits.SystemBaseLimit.StreamsOutbound; got != 2048 {
		t.Fatalf("StreamsOutbound = %d, want 2048", got)
	}
	if got := limits.SystemBaseLimit.Streams; got != 2048 {
		t.Fatalf("Streams = %d, want 2048", got)
	}
}

func TestResourceLimitTraceReporterTracksScopeLimits(t *testing.T) {
	reporter := newResourceLimitTraceReporter()
	limit := rcmgr.BaseLimit{StreamsInbound: 10, StreamsOutbound: 20, Streams: 30, Memory: 40}

	reporter.ConsumeEvent(rcmgr.TraceEvt{Type: rcmgr.TraceCreateScopeEvt, Name: "test-scope", Limit: limit})
	if got := reporter.limits["test-scope"]; got == nil {
		t.Fatal("scope limit was not recorded")
	}

	reporter.ConsumeEvent(rcmgr.TraceEvt{
		Type:      rcmgr.TraceBlockAddStreamEvt,
		Name:      "test-scope",
		DeltaIn:   1,
		StreamsIn: 10,
	})
	reporter.ConsumeEvent(rcmgr.TraceEvt{Type: rcmgr.TraceDestroyScopeEvt, Name: "test-scope"})
	if _, ok := reporter.limits["test-scope"]; ok {
		t.Fatal("scope limit was not removed")
	}
}
