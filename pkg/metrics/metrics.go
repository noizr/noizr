package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// Event metrics
	EventsReceived = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "noizr_events_received_total",
			Help: "Total number of events received by source",
		},
		[]string{"source", "rule"},
	)

	EventsProcessed = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "noizr_events_processed_total",
			Help: "Total number of events processed by AI",
		},
		[]string{"severity", "confidence_level"},
	)

	EventsForwarded = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "noizr_events_forwarded_total",
			Help: "Total number of events forwarded to external systems",
		},
		[]string{"status"},
	)

	// Processing metrics
	ProcessingDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "noizr_processing_duration_seconds",
			Help:    "Time spent processing events",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"component"},
	)

	AIAnalysisDuration = promauto.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "noizr_ai_analysis_duration_seconds",
			Help:    "Time spent on AI analysis",
			Buckets: prometheus.DefBuckets,
		},
	)

	// Queue metrics
	QueueSize = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "noizr_queue_size",
			Help: "Current number of events in queue",
		},
		[]string{"queue_type"},
	)

	// Error metrics
	ErrorsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "noizr_errors_total",
			Help: "Total number of errors by type",
		},
		[]string{"component", "error_type"},
	)

	// AI provider metrics
	AITokenUsage = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "noizr_ai_tokens_used_total",
			Help: "Total number of AI tokens used",
		},
		[]string{"model", "type"},
	)

	AICostEstimate = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "noizr_ai_cost_estimate_usd",
			Help: "Estimated cost of AI operations in USD",
		},
		[]string{"model"},
	)

	// Health check metrics
	HealthStatus = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "noizr_health_status",
			Help: "Health status of components (1=healthy, 0=unhealthy)",
		},
		[]string{"component"},
	)
)

// RecordEventReceived records a received event
func RecordEventReceived(source, rule string) {
	EventsReceived.WithLabelValues(source, rule).Inc()
}

// RecordEventProcessed records a processed event
func RecordEventProcessed(severity, confidenceLevel string) {
	EventsProcessed.WithLabelValues(severity, confidenceLevel).Inc()
}

// RecordEventForwarded records a forwarded event
func RecordEventForwarded(status string) {
	EventsForwarded.WithLabelValues(status).Inc()
}

// RecordProcessingDuration records processing time
func RecordProcessingDuration(component string, duration float64) {
	ProcessingDuration.WithLabelValues(component).Observe(duration)
}

// RecordAIAnalysisDuration records AI analysis time
func RecordAIAnalysisDuration(duration float64) {
	AIAnalysisDuration.Observe(duration)
}

// RecordQueueSize records current queue size
func RecordQueueSize(queueType string, size float64) {
	QueueSize.WithLabelValues(queueType).Set(size)
}

// RecordError records an error
func RecordError(component, errorType string) {
	ErrorsTotal.WithLabelValues(component, errorType).Inc()
}

// RecordTokenUsage records AI token usage
func RecordTokenUsage(model, tokenType string, count int) {
	AITokenUsage.WithLabelValues(model, tokenType).Add(float64(count))
}

// RecordCostEstimate records estimated AI cost
func RecordCostEstimate(model string, costUSD float64) {
	AICostEstimate.WithLabelValues(model).Add(costUSD)
}

// RecordHealthStatus records component health
func RecordHealthStatus(component string, healthy bool) {
	status := 0.0
	if healthy {
		status = 1.0
	}
	HealthStatus.WithLabelValues(component).Set(status)
}
