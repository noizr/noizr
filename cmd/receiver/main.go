package main

import (
	"encoding/json"
	"io"
	"net/http"

	"noizr/pkg/app"
	"noizr/pkg/config"
	"noizr/pkg/health"
	"noizr/pkg/logger"
	"noizr/pkg/metrics"
	"noizr/pkg/models"
	"noizr/pkg/store"
)

// Global variable for Redis store to make it accessible to handlers
var redisStore *store.RedisStore

func main() {
	var cfg *config.Config
	cfg, redisStore = app.Start("receiver")
	defer redisStore.Close()

	router := app.NewRouter(cfg, health.NewChecker(redisStore.Ping, nil))
	router.HandleFunc("/api/events/falco", handleFalcoEvent).Methods("POST")

	if logger.IsDebug() {
		logger.Logger.Debug("Running in DEBUG mode - full event details will be logged")
	}
	app.Serve(cfg, router)
}

// Add debug logging for incoming Falco events
func handleFalcoEvent(w http.ResponseWriter, r *http.Request) {
	log := logger.Logger

	// Read the request body
	body, err := io.ReadAll(r.Body)
	if err != nil {
		log.Errorf("Failed to read request body: %v", err)
		http.Error(w, "Failed to read request body", http.StatusBadRequest)
		return
	}

	// Parse the Falco event
	var event models.FalcoEvent
	if err := json.Unmarshal(body, &event); err != nil {
		log.Errorf("Failed to parse Falco event: %v", err)
		http.Error(w, "Failed to parse Falco event", http.StatusBadRequest)
		return
	}

	// Record metrics
	metrics.RecordEventReceived(event.Source, event.Rule)

	// Log the event in debug mode
	if logger.IsDebug() {
		prettyJSON, err := json.MarshalIndent(event, "", "  ")
		if err != nil {
			log.Debugf("Received Falco event: %s (could not format JSON)", event.Rule)
		} else {
			log.Debugf("Received Falco event: \n%s", string(prettyJSON))
		}
	} else {
		// Just log a summary in non-debug mode
		log.Infof("Received Falco event: Rule=%s Priority=%s", event.Rule, event.Priority)
	}

	// Store the event in Redis
	if err := redisStore.AddRawEvent(r.Context(), event); err != nil {
		log.Errorf("Failed to store event: %v", err)
		metrics.RecordError("receiver", "store")
		http.Error(w, "Failed to store event", http.StatusInternalServerError)
		return
	}

	// Return a success response
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"accepted"}`))
}
