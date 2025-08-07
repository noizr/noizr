package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"

	"noizr/pkg/config"
	"noizr/pkg/health"
	"noizr/pkg/logger"
	"noizr/pkg/metrics"
	"noizr/pkg/models"
	"noizr/pkg/store"

	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Global variable for Redis store to make it accessible to handlers
var redisStore *store.RedisStore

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

	// Initialize Redis store (set to global variable)
	var initErr error
	redisStore, initErr = store.NewRedisStore(
		cfg.Redis.Address,
		cfg.Redis.Password,
		cfg.Redis.DB,
	)
	if initErr != nil {
		log.Fatalf("Failed to connect to Redis: %v", initErr)
	}
	defer redisStore.Close()

	// Create router
	router := mux.NewRouter()

	// Initialize health checker
	healthChecker := health.NewHealthChecker(redisStore, nil)

	// Register routes
	router.HandleFunc("/health", healthChecker.HealthHandler()).Methods("GET")

	// Register metrics endpoint
	if cfg.Metrics.Enabled {
		router.Handle(cfg.Metrics.Path, promhttp.Handler()).Methods("GET")
		log.Infof("Metrics endpoint enabled at %s", cfg.Metrics.Path)
	}

	// Register Falco events endpoint
	router.HandleFunc("/api/events/falco", handleFalcoEvent).Methods("POST")

	// Log server startup information
	serverAddr := fmt.Sprintf(":%d", cfg.Server.Port)
	log.Infof("Starting Noizr receiver on port %d", cfg.Server.Port)
	log.Infof("Redis connected at %s", cfg.Redis.Address)

	if logger.IsDebug() {
		log.Debug("Running in DEBUG mode - full event details will be logged")
	}

	// Start the server
	if err := http.ListenAndServe(serverAddr, router); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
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
		http.Error(w, "Failed to store event", http.StatusInternalServerError)
		return
	}

	// Return a success response
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"accepted"}`))
}
