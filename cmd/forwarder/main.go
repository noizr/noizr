package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"time"
	
	"noizr/pkg/config"
	"noizr/pkg/logger"
	"noizr/pkg/models"
	"noizr/pkg/store"
)

func main() {
	cfgFile := flag.String("config", "", "config file")
	logLvl  := flag.String("log-level", "info", "debug|info|warn|error")
	flag.Parse()

	logger.Initialize(*logLvl)
	log := logger.Logger

	cfg, err := config.LoadConfig(*cfgFile)
	if err != nil { log.Fatalf("config: %v", err) }

	redisStore, err := store.NewRedisStore(cfg.Redis.Address, cfg.Redis.Password, cfg.Redis.DB)
	if err != nil { log.Fatalf("redis: %v", err) }
	defer redisStore.Close()

	if !cfg.Forwarder.Enabled {
		log.Info("forwarder disabled – exiting")
		return
	}

	log.Infof("🚚 Forwarder up – webhook %s", cfg.Forwarder.URL)

	ctx := context.Background()
	for {
		raw, err := redisStore.PopEnrichedEvent(ctx, 5*time.Second)
		if err != nil {
			log.Errorf("redis pop: %v", err)
			time.Sleep(time.Second)
			continue
		}
		if raw == "" { // timeout – just loop
			continue
		}

		var evt models.EnrichedEvent
		if err := json.Unmarshal([]byte(raw), &evt); err != nil {
			log.Errorf("bad event json: %v", err)
			continue
		}

		if err := postEvent(cfg, raw); err != nil {
			log.Errorf("post failed: %v", err)
			// optional retry-push
			_ = redisStore.StoreProcessedEvent(ctx, evt)
			continue
		}
		log.Infof("forwarded event %s (severity %s)", evt.ID, evt.Severity)
	}
}

func postEvent(cfg *config.Config, body string) error {
	req, err := http.NewRequest("POST", cfg.Forwarder.URL, bytes.NewBufferString(body))
	if err != nil { return err }
	req.Header.Set("Content-Type", "application/json")
	if tok := cfg.Forwarder.AuthToken; tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil { return err }
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		b,_ := io.ReadAll(resp.Body)
		return fmt.Errorf("status %d – %s", resp.StatusCode, string(b))
	}
	return nil
}

// forwardEvent sends an event to the configured webhook with retries
func forwardEvent(ctx context.Context, client *http.Client, event *models.EnrichedEvent, url, authToken string, retries int) error {
	log := logger.Logger
	
	// Marshal the event to JSON
	eventJSON, err := json.Marshal(event)
	if err != nil {
		return err
	}
	
	// Prepare request
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewBuffer(eventJSON))
	if err != nil {
		return err
	}
	
	// Set headers
	req.Header.Set("Content-Type", "application/json")
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}
	
	// Try to send with retries
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			log.Debugf("Retry attempt %d for event %s", attempt, event.ID)
			// Exponential backoff: 1s, 2s, 4s, etc.
			time.Sleep(time.Duration(1<<uint(attempt-1)) * time.Second)
		}
		
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		
		defer resp.Body.Close()
		
		// Check if the request was successful
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		
		lastErr = fmt.Errorf("received HTTP status %d", resp.StatusCode)
	}
	
	return lastErr
} 