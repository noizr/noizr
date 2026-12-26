package main

import (
	"context"
	"errors"
	"fmt"
	"os/signal"
	"syscall"
	"time"

	"noizr/pkg/ai"
	"noizr/pkg/ai/openai"
	"noizr/pkg/app"
	"noizr/pkg/circuitbreaker"
	"noizr/pkg/config"
	"noizr/pkg/health"
	"noizr/pkg/logger"
	"noizr/pkg/metrics"
	"noizr/pkg/models"
	"noizr/pkg/store"
)

const (
	pollInterval = time.Second
	statInterval = 30 * time.Second
	// maxBatchEvents limits how many events go into one AI request
	maxBatchEvents = 100
	// unforwardedKeep is how many enriched events are kept for later when the
	// forwarder is disabled and nothing empties the queue
	unforwardedKeep = 1000
)

// WorkloadEvents tracks the events collected for one workload
type WorkloadEvents struct {
	Events       []models.FalcoEvent
	FirstEventAt time.Time
	LastEventAt  time.Time
}

// Processor groups events by workload, has them analyzed and queues the threats
type Processor struct {
	store     *store.RedisStore
	ai        ai.Provider
	breaker   *circuitbreaker.CircuitBreaker
	cfg       *config.Config
	workloads map[string]*WorkloadEvents
}

func main() {
	cfg, redisStore := app.Start("processor")
	defer redisStore.Close()
	log := logger.Logger

	if cfg.OpenAI.APIKey == "" {
		log.Fatal("OpenAI API key is required: set openai.api_key or NOIZR_OPENAI_API_KEY")
	}
	aiProvider := openai.New(openai.Config{
		APIKey:          cfg.OpenAI.APIKey,
		BaseURL:         cfg.OpenAI.BaseURL,
		Model:           cfg.OpenAI.Model,
		ReasoningEffort: cfg.OpenAI.ReasoningEffort,
		Temperature:     cfg.OpenAI.Temperature,
		MaxTokens:       cfg.OpenAI.MaxTokens,
		Timeout:         cfg.OpenAI.Timeout,
		SystemPrompt:    cfg.OpenAI.SystemPrompt,
	}, log)
	defer aiProvider.Close()

	breaker := circuitbreaker.New(cfg.CircuitBreaker.FailureThreshold, cfg.CircuitBreaker.Timeout, cfg.CircuitBreaker.SuccessThreshold)
	breaker.OnStateChange(func(from, to circuitbreaker.State) {
		log.Warnf("AI circuit breaker: %s -> %s", from, to)
	})

	aiHealthy := func() bool { return breaker.GetState() == circuitbreaker.Closed }
	go app.Serve(cfg, app.NewRouter(cfg, health.NewChecker(redisStore.Ping, aiHealthy)))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	p := &Processor{
		store:     redisStore,
		ai:        aiProvider,
		breaker:   breaker,
		cfg:       cfg,
		workloads: make(map[string]*WorkloadEvents),
	}
	p.Run(ctx)
	log.Info("Processor exiting")
}

// Run collects and processes events until ctx is canceled. Events stay pending
// in Redis until they are fully handled, so whatever is in progress when the
// processor stops is picked up again by the next run.
func (p *Processor) Run(ctx context.Context) {
	log := logger.Logger
	log.Infof("Starting event collection with correlation window: %v, idle threshold: %v",
		p.correlationWindow(), p.idleThreshold())

	recovered := false
	var lastStats time.Time
	for ctx.Err() == nil {
		var events []models.FalcoEvent
		var err error
		if recovered {
			events, err = p.store.GetNewEvents(ctx, pollInterval)
		} else {
			events, err = p.store.GetUnfinishedEvents(ctx)
		}
		if err != nil {
			if ctx.Err() == nil {
				log.Errorf("Failed to retrieve events: %v", err)
				metrics.RecordError("processor", "store")
				sleep(ctx, pollInterval)
			}
			continue
		}
		if !recovered {
			recovered = true
			if len(events) > 0 {
				log.Infof("Resuming %d unfinished events from an earlier run", len(events))
			}
		}

		p.collect(events, time.Now())
		p.processDue(ctx, time.Now())

		if time.Since(lastStats) >= statInterval {
			lastStats = time.Now()
			p.reportStatus(ctx)
		}
	}
}

func (p *Processor) correlationWindow() time.Duration {
	return time.Duration(p.cfg.ProcessorSettings.CorrelationTimeframeMinutes) * time.Minute
}

func (p *Processor) idleThreshold() time.Duration {
	return time.Duration(p.cfg.ProcessorSettings.IdleProcessingThresholdSeconds) * time.Second
}

// collect adds events to their workloads
func (p *Processor) collect(events []models.FalcoEvent, now time.Time) {
	for _, event := range events {
		id := extractWorkloadID(event)
		workload, exists := p.workloads[id]
		if !exists {
			workload = &WorkloadEvents{FirstEventAt: now}
			p.workloads[id] = workload
			logger.Logger.Infof("Starting collection for new workload: %s", id)
		}
		workload.Events = append(workload.Events, event)
		workload.LastEventAt = now
	}
}

// processDue processes the workloads that went idle, reached the end of the
// correlation window or filled a batch. Those that fail are kept for a retry.
func (p *Processor) processDue(ctx context.Context, now time.Time) {
	log := logger.Logger

	for id, workload := range p.workloads {
		idle := now.Sub(workload.LastEventAt)
		total := now.Sub(workload.FirstEventAt)
		log.Debugf("IDLE CHECK: Workload %s idle for %v (threshold: %v) | total %v | events: %d",
			id, idle.Round(time.Second), p.idleThreshold(), total.Round(time.Second), len(workload.Events))
		if idle < p.idleThreshold() && total < p.correlationWindow() && len(workload.Events) < maxBatchEvents {
			continue
		}

		batch := workload.Events
		if len(batch) > maxBatchEvents {
			batch = batch[:maxBatchEvents]
		}
		log.Infof("Processing workload %s: %d events, idle for %v, collected over %v",
			id, len(batch), idle.Round(time.Second), total.Round(time.Second))

		err := p.processBatch(ctx, batch)
		if errors.Is(err, circuitbreaker.ErrOpen) || ctx.Err() != nil {
			return // nothing else would get through either
		}
		if err != nil {
			log.Errorf("Failed to process workload %s, will retry: %v", id, err)
			continue
		}

		workload.Events = workload.Events[len(batch):]
		if len(workload.Events) == 0 {
			delete(p.workloads, id)
		}
	}
}

// processBatch analyzes events, queues the result if it is a threat and then
// acknowledges the events. On error the events are left unacknowledged.
func (p *Processor) processBatch(ctx context.Context, events []models.FalcoEvent) error {
	log := logger.Logger
	start := time.Now()

	enriched, err := p.analyze(ctx, events)
	if err != nil {
		return err
	}

	if enriched != nil {
		var keep int64
		if !p.cfg.Forwarder.Enabled {
			keep = unforwardedKeep
		}
		if err := p.store.StoreProcessedEvent(ctx, *enriched, keep); err != nil {
			metrics.RecordError("processor", "store")
			return fmt.Errorf("store processed event: %w", err)
		}
		log.Infof("Stored processed event: %s (Severity: %s, Confidence: %.2f)",
			enriched.ID, enriched.Severity, enriched.ConfidenceScore)
		metrics.RecordEventProcessed(enriched.Severity, confidenceLevel(enriched.ConfidenceScore))

		// If forwarder is not enabled, print the enriched event to standard output
		if !p.cfg.Forwarder.Enabled {
			prettyPrintEvent(enriched)
		}
	}

	ids := make([]string, len(events))
	for i, event := range events {
		ids[i] = event.StreamID
	}
	if err := p.store.AcknowledgeEvents(ctx, ids); err != nil {
		// The result is stored; a retry now would only duplicate it
		log.Errorf("Failed to acknowledge events: %v", err)
		metrics.RecordError("processor", "store")
	}
	metrics.RecordProcessingDuration("processor", time.Since(start).Seconds())
	return nil
}

// analyze returns the enriched event to forward, or nil when there is none
func (p *Processor) analyze(ctx context.Context, events []models.FalcoEvent) (*models.EnrichedEvent, error) {
	log := logger.Logger

	var enriched *models.EnrichedEvent
	var unanalyzable error
	err := p.breaker.Execute(func() error {
		var err error
		enriched, err = p.ai.AnalyzeEvents(ctx, events)
		if errors.Is(err, ai.ErrUnanalyzable) {
			unanalyzable = err // specific to these events, not an outage
			return nil
		}
		return err
	})
	if err != nil {
		if !errors.Is(err, circuitbreaker.ErrOpen) {
			metrics.RecordError("processor", "ai")
		}
		return nil, err
	}

	if unanalyzable != nil {
		log.Errorf("Passing on %d events without AI analysis: %v", len(events), unanalyzable)
		metrics.RecordError("processor", "unanalyzable")
		return unanalyzedEvent(events), nil
	}
	if enriched == nil {
		metrics.RecordEventProcessed("None", "benign")
		return nil, nil
	}
	if enriched.ConfidenceScore < p.cfg.ProcessorSettings.MinConfidenceScore {
		log.Infof("Skipping %s threat, confidence %.2f is below %.2f: %s", enriched.Severity,
			enriched.ConfidenceScore, p.cfg.ProcessorSettings.MinConfidenceScore, enriched.Summary)
		metrics.RecordEventProcessed(enriched.Severity, "below_minimum")
		return nil, nil
	}
	return enriched, nil
}

// unanalyzedEvent wraps events the AI could not judge, so that they still reach
// a person
func unanalyzedEvent(events []models.FalcoEvent) *models.EnrichedEvent {
	return &models.EnrichedEvent{
		ID:             models.NewEventID(),
		Summary:        fmt.Sprintf("AI analysis failed for %d events. First event: %s", len(events), events[0].Output),
		Severity:       models.SeverityFromPriority(events),
		Recommendation: "Review the original events manually. The severity comes from the Falco priority.",
		OriginalEvents: events,
		CreatedAt:      time.Now().UTC(),
	}
}

func confidenceLevel(score float64) string {
	switch {
	case score >= 0.8:
		return "high"
	case score >= 0.5:
		return "medium"
	default:
		return "low"
	}
}

// reportStatus logs what is being collected and updates the queue metrics
func (p *Processor) reportStatus(ctx context.Context) {
	for id, workload := range p.workloads {
		logger.Logger.Infof("Workload %s: %d events, idle for %v, total time %v", id, len(workload.Events),
			time.Since(workload.LastEventAt).Round(time.Second), time.Since(workload.FirstEventAt).Round(time.Second))
	}
	if raw, enriched, err := p.store.QueueSizes(ctx); err == nil {
		metrics.RecordQueueSize("raw", float64(raw))
		metrics.RecordQueueSize("enriched", float64(enriched))
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// extractWorkloadID returns the key that groups related events
func extractWorkloadID(event models.FalcoEvent) string {
	// For each field, both try direct access and check OutputFields map

	// Try to get container ID first
	if containerID, ok := event.OutputFields["container.id"].(string); ok && containerID != "" {
		return "container:" + containerID
	}

	// Next try container.image value which is sometimes available
	if containerImage, ok := event.OutputFields["container.image.repository"].(string); ok && containerImage != "" {
		return "container-image:" + containerImage
	}

	// Fall back to container name
	if containerName, ok := event.OutputFields["container.name"].(string); ok && containerName != "" {
		return "container:" + containerName
	}

	// Check for any k8s pod info
	if podName, ok := event.OutputFields["k8s.pod.name"].(string); ok && podName != "" {
		return "pod:" + podName
	}

	// If no container/pod info, check for process info that might group related events
	if procName, ok := event.OutputFields["proc.name"].(string); ok && procName != "" {
		if procCmdline, ok := event.OutputFields["proc.cmdline"].(string); ok && procCmdline != "" {
			return "process:" + procName + ":" + truncateString(procCmdline, 20)
		}
		return "process:" + procName
	}

	// If no container info, try to get host info
	if hostname, ok := event.OutputFields["host.name"].(string); ok && hostname != "" {
		return "host:" + hostname
	}

	// If we can't find any identifiers, use a combination of fields as a last resort
	if event.Rule != "" && event.Source != "" {
		return "rule-source:" + event.Source + ":" + event.Rule
	} else if event.Rule != "" {
		return "rule:" + event.Rule
	}

	// Ultimate fallback - just use the first part of the output as a key
	if event.Output != "" {
		return "output:" + truncateString(event.Output, 30)
	}

	// Ultimate fallback
	return "unknown:" + time.Now().Format("20060102-150405")
}

// Helper function to truncate strings
func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

// prettyPrintEvent prints an enriched event to standard output
func prettyPrintEvent(event *models.EnrichedEvent) {
	fmt.Println("\n=== PROCESSED SECURITY EVENT ===")
	fmt.Printf("ID: %s\n", event.ID)
	fmt.Printf("Severity: %s\n", event.Severity)
	fmt.Printf("Confidence: %.2f\n", event.ConfidenceScore)
	fmt.Printf("Created: %s\n", event.CreatedAt.Format(time.RFC3339))
	fmt.Println("\n=== SUMMARY ===")
	fmt.Println(event.Summary)
	fmt.Println("\n=== RECOMMENDATION ===")
	fmt.Println(event.Recommendation)
	fmt.Println("\n=== ORIGINAL EVENTS ===")
	for i, originalEvent := range event.OriginalEvents {
		fmt.Printf("[%d] %s (Priority: %s, Rule: %s)\n",
			i+1, originalEvent.Output, originalEvent.Priority, originalEvent.Rule)
	}
	fmt.Println("\n==============================")
}
