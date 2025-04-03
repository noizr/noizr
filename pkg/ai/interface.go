package ai

import (
	"context"
	"noizr/pkg/models"
)

// Provider defines the interface for AI providers
type Provider interface {
	// AnalyzeEvents analyzes a batch of events and determines if they represent a real threat
	AnalyzeEvents(ctx context.Context, events []models.FalcoEvent) (*models.EnrichedEvent, error)
	
	// Close closes any connections or resources
	Close() error
} 