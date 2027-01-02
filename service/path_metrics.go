package service

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

type pathMetrics struct {
	tasks     *prometheus.CounterVec
	duration  *prometheus.HistogramVec
	queueFull prometheus.Counter
	hits      prometheus.Counter
	fallbacks *prometheus.CounterVec
	managed   prometheus.Gauge
	drain     prometheus.Histogram
}

var optimizationMetrics = sync.OnceValue(func() *pathMetrics {
	metrics := &pathMetrics{
		tasks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "pnet_path_tasks_total", Help: "Path tasks by action, origin and outcome.",
		}, []string{"action", "origin", "outcome"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "pnet_path_task_duration_seconds", Help: "Path task duration from execution to result.",
			Buckets: []float64{.05, .25, .5, 1, 2, 4, 8, 15},
		}, []string{"action", "transport"}),
		queueFull: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "pnet_path_queue_rejected_total", Help: "Path tasks rejected at the queue limit.",
		}),
		hits: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "pnet_path_preference_hits_total", Help: "First successful business stream on a path preference.",
		}),
		fallbacks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "pnet_path_fallbacks_total", Help: "Path preference withdrawals.",
		}, []string{"reason"}),
		managed: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "pnet_path_connections", Help: "Currently tracked isolated QUIC sessions.",
		}),
		drain: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "pnet_path_drain_duration_seconds", Help: "Time spent draining a managed path.",
			Buckets: []float64{.1, 1, 5, 30, 60, 300, 600, 1800},
		}),
	}
	prometheus.MustRegister(metrics.tasks, metrics.duration, metrics.queueFull, metrics.hits,
		metrics.fallbacks, metrics.managed, metrics.drain)
	return metrics
})

func (m *pathManager) observeDrain(path *managedPath) {
	if path.draining && !path.drainedAt.IsZero() {
		m.metrics.drain.Observe(max(0, m.now().Sub(path.drainedAt).Seconds()))
	}
}

func (m *pathManager) countConnections() {
	n := len(m.network.PathConns())
	m.metrics.managed.Add(float64(n - m.countedConns))
	m.countedConns = n
}
