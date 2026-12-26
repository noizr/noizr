package health

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"noizr/pkg/metrics"
)

// Checker reports the health of a service and what it depends on
type Checker struct {
	dependency string
	ping       func(context.Context) error
	aiHealthy  func() bool
}

// NewChecker creates a health checker for a service that cannot work without the
// named dependency. aiHealthy is nil for services that do not use an AI provider.
func NewChecker(dependency string, ping func(context.Context) error, aiHealthy func() bool) *Checker {
	return &Checker{dependency: dependency, ping: ping, aiHealthy: aiHealthy}
}

// Handler answers health requests. Only the dependency decides the overall status: while
// the AI provider is down, events wait in Redis and nothing is lost.
func (c *Checker) Handler(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	healthy := c.ping(ctx) == nil
	components := map[string]bool{c.dependency: healthy}
	if c.aiHealthy != nil {
		components["ai"] = c.aiHealthy()
	}
	for name, healthy := range components {
		metrics.RecordHealthStatus(name, healthy)
	}

	status, code := "healthy", http.StatusOK
	if !healthy {
		status, code = "unhealthy", http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": status, "components": components})
}
