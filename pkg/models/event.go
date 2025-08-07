package models

import (
	"time"
)

// FalcoEvent represents a security event from Falco
type FalcoEvent struct {
	Output       string                 `json:"output"`
	Priority     string                 `json:"priority"`
	Rule         string                 `json:"rule"`
	Time         string                 `json:"time"`
	Source       string                 `json:"source"`
	OutputFields map[string]interface{} `json:"output_fields"`
	StreamID     string                 `json:"-"` // Used for acknowledgment, not stored in JSON
	// Add any additional fields from models.go here
}

// EnrichedEvent represents a processed security event with AI analysis
type EnrichedEvent struct {
	ID              string       `json:"id"`
	Summary         string       `json:"summary"`
	Severity        string       `json:"severity"`
	Recommendation  string       `json:"recommendation"`
	OriginalEvents  []FalcoEvent `json:"originalEvents"`
	CreatedAt       time.Time    `json:"createdAt"`
	ConfidenceScore float64      `json:"confidenceScore"`
	// Add any additional fields from models.go here
}
