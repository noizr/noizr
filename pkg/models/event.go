package models

import (
	"crypto/rand"
	"encoding/hex"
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
}

// NewEventID creates a unique ID for an enriched event
func NewEventID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // never fails on supported platforms
	return hex.EncodeToString(b)
}

// SeverityFromPriority returns the severity of the most urgent Falco priority
// among the events. It is used when no AI verdict is available.
func SeverityFromPriority(events []FalcoEvent) string {
	names := []string{"Low", "Medium", "High", "Critical"}
	highest := 0
	for _, event := range events {
		level := 0
		switch event.Priority {
		case "Emergency", "Alert", "Critical":
			level = 3
		case "Error":
			level = 2
		case "Warning":
			level = 1
		}
		if level > highest {
			highest = level
		}
	}
	return names[highest]
}
