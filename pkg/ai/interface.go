package ai

import (
	"context"
	"errors"

	"noizr/pkg/models"
)

// ErrUnanalyzable marks failures that retrying the same events cannot fix, such
// as a request the provider rejects or a reply that holds no usable verdict.
var ErrUnanalyzable = errors.New("events could not be analyzed")

// Provider defines the interface for AI providers
type Provider interface {
	// AnalyzeEvents analyzes a batch of events and determines if they represent a
	// real threat. It returns nil, nil when the events are judged benign.
	AnalyzeEvents(ctx context.Context, events []models.FalcoEvent) (*models.EnrichedEvent, error)

	// Close closes any connections or resources
	Close() error
}
