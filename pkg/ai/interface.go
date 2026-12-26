package ai

import (
	"context"
	"errors"

	"noizr/pkg/inventory"
	"noizr/pkg/models"
)

// ErrUnanalyzable marks failures that retrying the same events cannot fix, such
// as a request the provider rejects or a reply that holds no usable verdict.
var ErrUnanalyzable = errors.New("events could not be analyzed")

// Provider defines the interface for AI providers
type Provider interface {
	// AnalyzeEvents analyzes a batch of events and determines if they represent a
	// real threat. findings are the known vulnerabilities of the image they come
	// from, or nil.
	AnalyzeEvents(ctx context.Context, events []models.FalcoEvent, findings *inventory.Findings) (*models.Verdict, error)

	// Close closes any connections or resources
	Close() error
}
