package main

import (
	"context"
	"errors"
	"fmt"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"noizr/pkg/ai"
	"noizr/pkg/ai/openai"
	"noizr/pkg/app"
	"noizr/pkg/circuitbreaker"
	"noizr/pkg/config"
	"noizr/pkg/health"
	"noizr/pkg/inventory"
	"noizr/pkg/logger"
	"noizr/pkg/metrics"
	"noizr/pkg/models"
	"noizr/pkg/store"
)

const (
	pollInterval = time.Second
	statInterval = 30 * time.Second
	// maxBatchEvents limits how many different events go into one AI request
	maxBatchEvents = 100
	// unforwardedKeep is how many enriched events are kept for later when the
	// forwarder is disabled and nothing empties the queue
	unforwardedKeep = 1000
)

// CollectedEvent is an event with its repeats
type CollectedEvent struct {
	models.FalcoEvent
	Fingerprint string
	StreamIDs   []string
}

// WorkloadEvents tracks the events collected for one workload
type WorkloadEvents struct {
	Events       []*CollectedEvent
	known        map[string]*CollectedEvent // by fingerprint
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
	go app.Serve(cfg, app.NewRouter(cfg, health.NewChecker("redis", redisStore.Ping, aiHealthy)))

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
			workload = &WorkloadEvents{FirstEventAt: now, known: map[string]*CollectedEvent{}}
			p.workloads[id] = workload
			logger.Logger.Infof("Starting collection for new workload: %s", id)
		}
		workload.add(event)
		workload.LastEventAt = now
	}
}

// add merges an event into an earlier one that it repeats
func (w *WorkloadEvents) add(event models.FalcoEvent) {
	fingerprint := event.Fingerprint()
	if known := w.known[fingerprint]; known != nil {
		known.Count = known.Occurrences() + 1
		known.LastTime = event.Time
		known.StreamIDs = append(known.StreamIDs, event.StreamID)
		return
	}
	collected := &CollectedEvent{
		FalcoEvent: event, Fingerprint: fingerprint, StreamIDs: []string{event.StreamID}}
	w.known[fingerprint] = collected
	w.Events = append(w.Events, collected)
}

// remove drops the first n events, which are finished
func (w *WorkloadEvents) remove(n int) {
	for _, event := range w.Events[:n] {
		delete(w.known, event.Fingerprint)
	}
	w.Events = w.Events[n:]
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
		err := p.processBatch(ctx, id, batch, now)
		if errors.Is(err, circuitbreaker.ErrOpen) || ctx.Err() != nil {
			return // nothing else would get through either
		}
		if err != nil {
			log.Errorf("Failed to process workload %s, will retry: %v", id, err)
			continue
		}

		log.Infof("Processed workload %s: %d events, idle for %v, collected over %v",
			id, len(batch), idle.Round(time.Second), total.Round(time.Second))
		workload.remove(len(batch))
		if len(workload.Events) == 0 {
			delete(p.workloads, id)
		}
	}
}

// processBatch analyzes events, saves the result and finishes the events. On error
// the events are left unacknowledged.
func (p *Processor) processBatch(ctx context.Context, workloadID string, batch []*CollectedEvent, now time.Time) error {
	log := logger.Logger
	start := time.Now()

	events := make([]models.FalcoEvent, len(batch))
	var fingerprints, streamIDs []string
	total := 0
	for i, event := range batch {
		events[i] = event.FalcoEvent
		fingerprints = append(fingerprints, event.Fingerprint)
		streamIDs = append(streamIDs, event.StreamIDs...)
		total += event.Occurrences()
	}

	if p.repeatWindow() > 0 {
		id, err := p.store.FindRepeated(ctx, fingerprints)
		if err == nil && id != "" {
			err = p.store.AddRepeats(ctx, id, total, now, streamIDs)
		}
		if err != nil {
			metrics.RecordError("processor", "store")
			return fmt.Errorf("look up repeated events: %w", err)
		}
		if id != "" {
			log.Infof("Added %d repeated events to alert %s", total, id)
			metrics.RecordEventProcessed("None", "repeated")
			return nil
		}
	}

	container, findings := p.lookUp(ctx, events)
	alert, err := p.analyze(ctx, events, findings)
	if err != nil {
		return err
	}
	describe(alert, workloadID, events)
	alert.Vulnerabilities = findings
	switch {
	case container != nil:
		alert.Target = container.Target()
	case events[0].OnMachine():
		alert.Target = inventory.MachineTarget(events[0].Hostname)
	}

	result := store.Result{
		Alert:     *alert,
		Forward:   alert.Outcome == models.OutcomeThreat || alert.Outcome == models.OutcomeUnanalyzed,
		StreamIDs: streamIDs,
	}
	if !p.cfg.Forwarder.Enabled {
		result.QueueLimit = unforwardedKeep
	}
	if alert.Outcome != models.OutcomeUnanalyzed { // the next attempt may succeed
		result.Fingerprints, result.RepeatWindow = fingerprints, p.repeatWindow()
	}
	if err := p.store.SaveResult(ctx, result); err != nil {
		metrics.RecordError("processor", "store")
		return fmt.Errorf("store result: %w", err)
	}

	if result.Forward {
		log.Infof("Stored processed event: %s (Severity: %s, Confidence: %.2f)",
			alert.ID, alert.Severity, alert.ConfidenceScore)
		// If forwarder is not enabled, print the enriched event to standard output
		if !p.cfg.Forwarder.Enabled {
			prettyPrintEvent(alert)
		}
	}
	metrics.RecordProcessingDuration("processor", time.Since(start).Seconds())
	return nil
}

// lookUp finds the container the events come from and the known vulnerabilities of
// its image. Both are nil when unknown, which must not hold up an alert.
func (p *Processor) lookUp(ctx context.Context, events []models.FalcoEvent) (*inventory.Container, *inventory.Findings) {
	place, cluster := events[0].Place(), events[0].Cluster
	if events[0].OnMachine() {
		return nil, nil
	}
	failed := func(err error) {
		logger.Logger.Errorf("Failed to look up the container of an alert: %v", err)
		metrics.RecordError("processor", "store")
	}
	containers, err := p.store.GetContainers(ctx, cluster)
	if err != nil {
		failed(err)
		return nil, nil
	}
	container := inventory.NewIndex(containers.Containers).Find(place)
	if container == nil {
		return nil, nil
	}
	image, err := p.store.GetImage(ctx, cluster, container.ImageKey)
	if err != nil {
		failed(err)
		return container, nil
	}
	findings := inventory.FindingsFor(image, models.Programs(events))
	if findings != nil {
		findings.Image = container.Image
	}
	return container, findings
}

func (p *Processor) repeatWindow() time.Duration {
	return time.Duration(p.cfg.ProcessorSettings.RepeatWindowMinutes) * time.Minute
}

// analyze has the AI judge the events. An error means that they can be tried again.
func (p *Processor) analyze(ctx context.Context, events []models.FalcoEvent, findings *inventory.Findings) (*models.EnrichedEvent, error) {
	log := logger.Logger

	var verdict *models.Verdict
	var unanalyzable error
	err := p.breaker.Execute(func() error {
		var err error
		verdict, err = p.ai.AnalyzeEvents(ctx, events, findings)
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

	alert := &models.EnrichedEvent{
		ID:              models.NewEventID(),
		Outcome:         models.OutcomeThreat,
		Summary:         verdict.Summary,
		Reasoning:       verdict.Reasoning,
		Severity:        verdict.Severity,
		Recommendation:  verdict.Recommendation,
		ConfidenceScore: verdict.Confidence,
		OriginalEvents:  events,
		CreatedAt:       time.Now().UTC(),
	}
	switch {
	case !verdict.IsThreat:
		alert.Outcome = models.OutcomeBenign
		log.Infof("AI judged %d events benign (confidence %.2f): %s", len(events), verdict.Confidence, verdict.Summary)
		metrics.RecordEventProcessed("None", "benign")
	case verdict.Confidence < p.cfg.ProcessorSettings.MinConfidenceScore:
		alert.Outcome = models.OutcomeLowConfidence
		log.Infof("Not forwarding %s threat, confidence %.2f is below %.2f: %s", verdict.Severity,
			verdict.Confidence, p.cfg.ProcessorSettings.MinConfidenceScore, verdict.Summary)
		metrics.RecordEventProcessed(verdict.Severity, "below_minimum")
	default:
		metrics.RecordEventProcessed(verdict.Severity, confidenceLevel(verdict.Confidence))
	}
	return alert, nil
}

// unanalyzedEvent wraps events the AI could not judge, so that they still reach
// a person
func unanalyzedEvent(events []models.FalcoEvent) *models.EnrichedEvent {
	return &models.EnrichedEvent{
		ID:             models.NewEventID(),
		Outcome:        models.OutcomeUnanalyzed,
		Summary:        fmt.Sprintf("The AI analysis failed. Falco reported: %s", events[0].Output),
		Severity:       models.SeverityFromPriority(events),
		Recommendation: "Review the original events manually. The severity comes from the Falco priority.",
		OriginalEvents: events,
		CreatedAt:      time.Now().UTC(),
	}
}

// describe fills in where the events happened
func describe(alert *models.EnrichedEvent, workloadID string, events []models.FalcoEvent) {
	alert.Workload = workloadID
	alert.Cluster = events[0].Cluster
	alert.RuleCounts = map[string]int{}
	first := func(have, field string, event models.FalcoEvent) string {
		if have != "" {
			return have
		}
		return event.Field(field)
	}
	for _, event := range events {
		alert.Namespace = first(alert.Namespace, "k8s.ns.name", event)
		alert.Pod = first(alert.Pod, "k8s.pod.name", event)
		alert.Container = first(alert.Container, "container.name", event)
		alert.Image = first(alert.Image, "container.image.repository", event)
		if event.Hostname != "" && !slices.Contains(alert.Nodes, event.Hostname) {
			alert.Nodes = append(alert.Nodes, event.Hostname)
		}
		if !slices.Contains(alert.Rules, event.Rule) {
			alert.Rules = append(alert.Rules, event.Rule)
		}
		alert.RuleCounts[event.Rule] += event.Occurrences()
		alert.EventCount += event.Occurrences()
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

	oldest := time.Now().AddDate(0, 0, -p.cfg.History.RetentionDays)
	if err := p.store.TrimAlerts(ctx, oldest, p.cfg.History.MaxAlerts); err != nil && ctx.Err() == nil {
		logger.Logger.Errorf("Failed to remove old alerts: %v", err)
		metrics.RecordError("processor", "store")
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// extractWorkloadID returns the key that groups related events: the container or
// pod they come from, or else the machine
func extractWorkloadID(event models.FalcoEvent) string {
	prefix := event.Cluster + "/"

	container := event.Field("container.id")
	if container == "host" {
		// Falco reports this for every process outside a container
		return prefix + "host:" + event.Hostname
	}
	if container != "" {
		return prefix + "container:" + container
	}
	if pod := event.Field("k8s.pod.name"); pod != "" {
		return prefix + "pod:" + event.Field("k8s.ns.name") + "/" + pod
	}
	if name := event.Field("container.name"); name != "" {
		return prefix + "container:" + event.Hostname + "/" + name
	}
	if image := event.Field("container.image.repository"); image != "" {
		return prefix + "image:" + image
	}

	// Kubernetes audit events have no container, but someone who caused them
	if user := event.Field("ka.user.name"); user != "" {
		return prefix + "user:" + user
	}
	if event.Hostname != "" {
		return prefix + "host:" + event.Hostname
	}
	if host := event.Field("host.name"); host != "" {
		return prefix + "host:" + host
	}
	if process := event.Field("proc.name"); process != "" {
		return prefix + "process:" + process
	}
	return prefix + "rule:" + event.Rule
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
