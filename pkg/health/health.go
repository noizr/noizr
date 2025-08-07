package health

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"noizr/pkg/metrics"
	"noizr/pkg/store"
)

// HealthChecker manages health checks for various components
type HealthChecker struct {
	store      *store.RedisStore
	aiProvider interface{} // AI provider interface
	mu         sync.RWMutex
	status     map[string]bool
	lastCheck  map[string]time.Time
	checkTTL   time.Duration
}

// NewHealthChecker creates a new health checker
func NewHealthChecker(store *store.RedisStore, aiProvider interface{}) *HealthChecker {
	return &HealthChecker{
		store:      store,
		aiProvider: aiProvider,
		status:     make(map[string]bool),
		lastCheck:  make(map[string]time.Time),
		checkTTL:   30 * time.Second, // Cache health status for 30 seconds
	}
}

// CheckHealth performs health checks for all components
func (h *HealthChecker) CheckHealth(ctx context.Context) map[string]interface{} {
	h.mu.Lock()
	defer h.mu.Unlock()

	now := time.Now()
	results := make(map[string]interface{})

	// Check Redis health
	if now.Sub(h.lastCheck["redis"]) > h.checkTTL {
		h.status["redis"] = h.checkRedisHealth(ctx)
		h.lastCheck["redis"] = now
	}
	results["redis"] = map[string]interface{}{
		"healthy":    h.status["redis"],
		"last_check": h.lastCheck["redis"],
	}

	// Check AI provider health
	if now.Sub(h.lastCheck["ai"]) > h.checkTTL {
		h.status["ai"] = h.checkAIHealth(ctx)
		h.lastCheck["ai"] = now
	}
	results["ai"] = map[string]interface{}{
		"healthy":    h.status["ai"],
		"last_check": h.lastCheck["ai"],
	}

	// Update metrics
	metrics.RecordHealthStatus("redis", h.status["redis"])
	metrics.RecordHealthStatus("ai", h.status["ai"])

	return results
}

// checkRedisHealth checks if Redis is healthy
func (h *HealthChecker) checkRedisHealth(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	err := h.store.Client.Ping(ctx).Err()
	return err == nil
}

// checkAIHealth checks if AI provider is healthy
func (h *HealthChecker) checkAIHealth(ctx context.Context) bool {
	// This is a basic check - in a real implementation, you might want to
	// make a test API call to the AI provider
	return true // Placeholder
}

// IsHealthy checks if a specific component is healthy
func (h *HealthChecker) IsHealthy(component string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()

	status, exists := h.status[component]
	if !exists {
		return false
	}

	// Check if the status is stale
	if time.Since(h.lastCheck[component]) > h.checkTTL {
		return false
	}

	return status
}

// HealthHandler returns an HTTP handler for health checks
func (h *HealthChecker) HealthHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		health := h.CheckHealth(ctx)

		// Determine overall health
		overallHealthy := true
		for _, data := range health {
			if dataMap, ok := data.(map[string]interface{}); ok {
				if healthy, exists := dataMap["healthy"].(bool); exists && !healthy {
					overallHealthy = false
					break
				}
			}
		}

		// Set response status
		if overallHealthy {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}

		// Return JSON response
		w.Header().Set("Content-Type", "application/json")
		statusText := "healthy"
		if !overallHealthy {
			statusText = "unhealthy"
		}
		fmt.Fprintf(w, `{"status":"%s","components":%v}`, statusText, health)
	}
}
