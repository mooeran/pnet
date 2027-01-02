package webui

import (
	"context"
	"errors"
	"time"
)

var (
	ErrPathBusy        = errors.New("path operation busy")
	ErrPathRateLimited = errors.New("path operation rate limited")
)

type PathActionRequest struct {
	Action    string `json:"action"`
	Ref       string `json:"ref"`
	RequestID string `json:"request_id"`
}

type PathOptimizationSettings struct {
	Mode      string `json:"mode"`
	Enabled   bool   `json:"enabled"`
	Accept    bool   `json:"accept"`
	Supported bool   `json:"supported"`
}

type PathStatusResponse struct {
	Mode         string         `json:"mode"`
	Enabled      bool           `json:"enabled"`
	Accept       bool           `json:"accept"`
	Supported    bool           `json:"supported"`
	Paused       bool           `json:"paused"`
	Reason       string         `json:"reason,omitempty"`
	Baselines    []PathBaseline `json:"baselines,omitempty"`
	PreferredRef string         `json:"preferred_ref,omitempty"`
	RestoreRef   string         `json:"restore_ref,omitempty"`
	LastReason   string         `json:"last_reason,omitempty"`
	LastFallback string         `json:"last_fallback,omitempty"`
	NextAllowed  time.Time      `json:"next_allowed,omitzero"`
	Draining     int            `json:"draining"`
	Used         bool           `json:"used"`
}

type PathBaseline struct {
	ConnRef     string   `json:"conn_ref"`
	Ref         string   `json:"ref,omitempty"`
	Transport   string   `json:"transport"`
	Direction   string   `json:"direction"`
	Reason      string   `json:"reason,omitempty"`
	CanProbe    bool     `json:"can_probe"`
	CanOptimize bool     `json:"can_optimize"`
	Streams     int      `json:"streams"`
	Candidates  int      `json:"candidates"`
	Sources     []string `json:"sources,omitempty"`
}

type PathTask struct {
	ID              string      `json:"id"`
	Action          string      `json:"action"`
	Source          string      `json:"source"`
	Status          string      `json:"status"`
	Reason          string      `json:"reason,omitempty"`
	BaselineRef     string      `json:"baseline_ref,omitempty"`
	CandidateRef    string      `json:"candidate_ref,omitempty"`
	CandidateSource string      `json:"candidate_source,omitempty"`
	StartedAt       time.Time   `json:"started_at,omitzero"`
	FinishedAt      time.Time   `json:"finished_at,omitzero"`
	UsedAt          time.Time   `json:"used_at,omitzero"`
	HandshakeMS     float64     `json:"handshake_ms,omitempty"`
	BaselineMS      [][]float64 `json:"baseline_ms,omitempty"`
	CandidateMS     [][]float64 `json:"candidate_ms,omitempty"`
	Draining        int         `json:"draining,omitempty"`
}

type pathActionBackend interface {
	PathStatus(ctx context.Context, name string) (PathStatusResponse, error)
	PathAction(ctx context.Context, name string, req PathActionRequest) (PathTask, error)
	PathHistory(ctx context.Context, name, taskID string) ([]PathTask, error)
}
