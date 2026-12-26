package metrics

import (
	"testing"
)

func TestRecordEventReceived(t *testing.T) {
	// Test that recording an event doesn't panic
	RecordEventReceived("test-source", "test-rule")
}

func TestRecordEventProcessed(t *testing.T) {
	// Test that recording a processed event doesn't panic
	RecordEventProcessed("High", "high")
}

func TestRecordEventForwarded(t *testing.T) {
	// Test that recording a forwarded event doesn't panic
	RecordEventForwarded("success")
}

func TestRecordProcessingDuration(t *testing.T) {
	// Test that recording processing duration doesn't panic
	RecordProcessingDuration("receiver", 1.5)
}

func TestRecordAIAnalysisDuration(t *testing.T) {
	// Test that recording AI analysis duration doesn't panic
	RecordAIAnalysisDuration(2.3)
}

func TestRecordQueueSize(t *testing.T) {
	// Test that recording queue size doesn't panic
	RecordQueueSize("raw", 10)
}

func TestRecordError(t *testing.T) {
	// Test that recording an error doesn't panic
	RecordError("receiver", "connection_failed")
}

func TestRecordTokenUsage(t *testing.T) {
	// Test that recording token usage doesn't panic
	RecordTokenUsage("gpt-4", "input", 100)
	RecordTokenUsage("gpt-4", "output", 50)
}

func TestRecordCostEstimate(t *testing.T) {
	// Test that recording cost estimate doesn't panic
	RecordCostEstimate("gpt-4", 0.05)
}

func TestRecordHealthStatus(t *testing.T) {
	// Test that recording health status doesn't panic
	RecordHealthStatus("redis", true)
	RecordHealthStatus("ai", false)
}
