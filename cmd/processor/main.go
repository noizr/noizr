package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	
	"noizr/pkg/ai"
	"noizr/pkg/ai/openai"
	"noizr/pkg/config"
	"noizr/pkg/logger"
	"noizr/pkg/store"
	"noizr/pkg/models"
)

// Define a type to track workload events
type WorkloadEvents struct {
	Events       []models.FalcoEvent
	FirstEventAt time.Time
	LastEventAt  time.Time
}

func main() {
	configPath := flag.String("config", "", "Path to config file")
	logLevel := flag.String("log-level", "info", "Log level (debug, info, warn, error)")
	flag.Parse()
	
	// Initialize logger
	logger.Initialize(*logLevel)
	log := logger.Logger
	
	// Load configuration
	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	
	// Initialize Redis store
	redisStore, err := store.NewRedisStore(
		cfg.Redis.Address,
		cfg.Redis.Password,
		cfg.Redis.DB,
	)
	if err != nil {
		log.Fatalf("Failed to connect to Redis: %v", err)
	}
	defer redisStore.Close()
	
	// Initialize AI provider
	aiProvider := openai.New(
		cfg.OpenAI.APIKey,
		cfg.OpenAI.Model,
		cfg.OpenAI.Temperature,
		cfg.OpenAI.MaxTokens,
		cfg.OpenAI.SystemPrompt,
		log,
	)
	defer aiProvider.Close()
	
	// Create context that will be canceled on shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	
	// Set up signal handling for graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	
	// Use our new collector instead of the ticker + processEvents approach
	go collectAndProcessEvents(ctx, redisStore, aiProvider, cfg)
	
	// Wait for shutdown signal
	<-quit
	log.Info("Shutting down processor...")
	cancel()
	log.Info("Processor exiting")
}

func collectAndProcessEvents(ctx context.Context, store *store.RedisStore, ai ai.Provider, cfg *config.Config) {
	log := logger.Logger
	
	// Map to track events by workload
	workloads := make(map[string]*WorkloadEvents)
	var workloadsMutex sync.Mutex
	
	// Set up timeframes
	correlationWindow := time.Duration(cfg.ProcessorSettings.CorrelationTimeframeMinutes) * time.Minute
	idleThreshold := time.Duration(cfg.ProcessorSettings.IdleProcessingThresholdSeconds) * time.Second
	if idleThreshold == 0 {
		idleThreshold = 60 * time.Second // Default to 60 seconds if not configured
	}
	
	// Create a ticker for checking new events
	checkInterval := 1 * time.Second  // Check for new events every second
	checkTicker := time.NewTicker(checkInterval)
	defer checkTicker.Stop()
	
	// Create a dedicated ticker JUST for checking idle workloads
	// This runs constantly to check for idle workloads, regardless of new events
	idleCheckInterval := 10 * time.Second
	idleCheckTicker := time.NewTicker(idleCheckInterval)
	defer idleCheckTicker.Stop()
	
	// ---- NEW: run the idle checker in its own goroutine ----
	go func() {
		for {
			select {
			case <-idleCheckTicker.C:
				checkAndProcessIdleWorkloads(
					ctx, store, ai, cfg,
					workloads, &workloadsMutex,
					correlationWindow, idleThreshold,
				)
			case <-ctx.Done():
				return
			}
		}
	}()
	
	// Create a diagnostic ticker to log workload status periodically
	diagTicker := time.NewTicker(30 * time.Second)
	defer diagTicker.Stop()
	
	log.Infof("Starting event collection with correlation window: %v, idle threshold: %v", 
		correlationWindow, idleThreshold)
	log.Infof("Idle workload check running every %v", idleCheckInterval)
	
	for {
		select {
		case <-ctx.Done():
			return
			
		case <-checkTicker.C:
			// Check for new events
			events, err := store.GetNewEvents(ctx)
			if err != nil {
				log.Errorf("Failed to retrieve events: %v", err)
				continue
			}
			
			if len(events) == 0 {
				continue  // No new events
			}
			
			// Acknowledge all events immediately
			streamIDs := make([]string, 0, len(events))
			for _, event := range events {
				streamIDs = append(streamIDs, event.StreamID)
			}
			
			if err := store.AcknowledgeEvents(ctx, streamIDs); err != nil {
				log.Errorf("Failed to acknowledge events: %v", err)
			}
			
			// Process events by workload
			workloadsMutex.Lock()
			for _, event := range events {
				// Extract workload ID from event
				workloadID := extractWorkloadID(event)
				
				// If this is a new workload, initialize its tracking
				if _, exists := workloads[workloadID]; !exists {
					workloads[workloadID] = &WorkloadEvents{
						Events:       []models.FalcoEvent{},
						FirstEventAt: time.Now(),
						LastEventAt:  time.Now(),
					}
					log.Infof("Starting collection for new workload: %s", workloadID)
				}
				
				// Add the event to the workload's collection
				workloads[workloadID].Events = append(workloads[workloadID].Events, event)
				workloads[workloadID].LastEventAt = time.Now()
				
				log.Debugf("Added event to workload %s, now has %d events", 
					workloadID, len(workloads[workloadID].Events))
			}
			workloadsMutex.Unlock()
			
		case <-diagTicker.C:
			// Diagnostic logging
			workloadsMutex.Lock()
			now := time.Now()
			if len(workloads) > 0 {
				log.Infof("=== WORKLOAD STATUS REPORT ===")
				for id, wl := range workloads {
					idleTime := now.Sub(wl.LastEventAt).Round(time.Second)
					totalTime := now.Sub(wl.FirstEventAt).Round(time.Second)
					log.Infof("Workload %s: %d events, idle for %v, total time %v", 
						id, len(wl.Events), idleTime, totalTime)
					
					// Add this to explicitly show when approaching idle threshold
					if idleTime > (idleThreshold * 3/4) {
						log.Infof("⚠️ Workload %s approaching idle threshold (%v/%v)", 
							id, idleTime, idleThreshold)
					}
				}
				log.Infof("==============================")
			}
			workloadsMutex.Unlock()
		}
	}
}

// Improve the idle check function with more explicit debugging
func checkAndProcessIdleWorkloads(ctx context.Context, 
	store *store.RedisStore, 
	ai ai.Provider, 
	cfg *config.Config,
	workloads map[string]*WorkloadEvents,
	mutex *sync.Mutex,
	correlationWindow time.Duration,
	idleThreshold time.Duration) {
	
	log := logger.Logger
	now := time.Now()
	
	mutex.Lock()
	defer mutex.Unlock()
	
	// Debug workload state on each check
	for workloadID, workload := range workloads {
		idleDuration := now.Sub(workload.LastEventAt)
		totalDuration := now.Sub(workload.FirstEventAt)
		
		// Always log idle status in debug mode for better visibility
		log.Debugf(
			"IDLE CHECK: Workload %s idle for %v (threshold: %v) | total %v | events: %d",
			workloadID,
			idleDuration.Round(time.Second),
			idleThreshold,
			totalDuration.Round(time.Second),
			len(workload.Events),
		)
		
		// Explicitly check and log when approaching idle threshold
		if idleDuration >= (idleThreshold*3/4) && idleDuration < idleThreshold {
			log.Infof("⚠️ Workload %s approaching idle threshold (%v/%v)", 
				workloadID, idleDuration.Round(time.Second), idleThreshold)
		}
		
		// IMMEDIATE PROCESSING once idle threshold is reached
		if idleDuration >= idleThreshold && len(workload.Events) > 0 {
			log.Infof("🔔 IDLE THRESHOLD REACHED: Processing workload %s after %v idle with %d events", 
				workloadID, idleDuration.Round(time.Second), len(workload.Events))
			
			// Create a copy of the events to process
			eventsToProcess := make([]models.FalcoEvent, len(workload.Events))
			copy(eventsToProcess, workload.Events)
			
			// Remove this workload from tracking
			delete(workloads, workloadID)
			
			// Process immediately, not in a goroutine to ensure it happens
			processEventBatch(ctx, store, ai, cfg, eventsToProcess)
			continue
		}
		
		// Process if correlation window is reached
		if totalDuration >= correlationWindow && len(workload.Events) > 0 {
			log.Infof("🔄 WINDOW COMPLETE: Processing workload %s after %v total with %d events", 
				workloadID, totalDuration.Round(time.Second), len(workload.Events))
			
			eventsToProcess := make([]models.FalcoEvent, len(workload.Events))
			copy(eventsToProcess, workload.Events)
			delete(workloads, workloadID)
			
			// Process immediately, not in a goroutine
			processEventBatch(ctx, store, ai, cfg, eventsToProcess)
		}
	}
	
	// Also perform cleanup of empty workloads
	var toDelete []string
	for workloadID, workload := range workloads {
		if len(workload.Events) == 0 {
			toDelete = append(toDelete, workloadID)
		}
	}
	
	for _, workloadID := range toDelete {
		delete(workloads, workloadID)
	}
}

// Improved extractWorkloadID to better handle test events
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

func processEventBatch(ctx context.Context, store *store.RedisStore, ai ai.Provider, 
	cfg *config.Config, events []models.FalcoEvent) {
	
	log := logger.Logger
	
	if len(events) == 0 {
		return
	}
	
	log.Infof("Processing batch of %d events", len(events))
	
	// Analyze events with AI
	enrichedEvent, err := ai.AnalyzeEvents(ctx, events)
	if err != nil {
		log.Errorf("Failed to analyze events: %v", err)
		return
	}
	
	// If the AI determined this wasn't a threat or confidence is too low, skip
	if enrichedEvent == nil {
		log.Debug("Events not classified as a threat, skipping")
		return
	}
	
	if enrichedEvent.ConfidenceScore < cfg.ProcessorSettings.MinConfidenceScore {
		log.Debugf("Confidence score too low: %f < %f", 
			enrichedEvent.ConfidenceScore, 
			cfg.ProcessorSettings.MinConfidenceScore)
		return
	}
	
	// Store the enriched event
	if err := store.StoreProcessedEvent(ctx, *enrichedEvent); err != nil {
		log.Errorf("Failed to store processed event: %v", err)
		return
	}
	
	log.Infof("Stored processed event: %s (Severity: %s, Confidence: %.2f)", 
		enrichedEvent.ID, enrichedEvent.Severity, enrichedEvent.ConfidenceScore)
	
	// If forwarder is not enabled, print the enriched event to standard output
	if !cfg.Forwarder.Enabled {
		prettyPrintEvent(enrichedEvent)
	}
}

// Add this new function to pretty print events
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
	fmt.Println("\n==============================\n")
} 