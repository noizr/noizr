package openai

import (
	"context"
	"fmt"
	"github.com/sashabaranov/go-openai"
	"github.com/sirupsen/logrus"
	"noizr/pkg/ai"
	"noizr/pkg/models"
	"time"
)

// Provider implements the ai.Provider interface using OpenAI
type Provider struct {
	client        *openai.Client
	model         string
	temperature   float32
	maxTokens     int
	systemPrompt  string
	log           *logrus.Logger
}

// New creates a new OpenAI provider
func New(apiKey, model string, temperature float32, maxTokens int, systemPrompt string, log *logrus.Logger) ai.Provider {
	client := openai.NewClient(apiKey)
	
	// Use default system prompt if not provided
	if systemPrompt == "" {
		systemPrompt = defaultSystemPrompt
	}
	
	return &Provider{
		client:       client,
		model:        model,
		temperature:  temperature,
		maxTokens:    maxTokens,
		systemPrompt: systemPrompt,
		log:          log,
	}
}

// AnalyzeEvents analyzes security events using OpenAI
func (p *Provider) AnalyzeEvents(ctx context.Context, events []models.FalcoEvent) (*models.EnrichedEvent, error) {
	if len(events) == 0 {
		return nil, fmt.Errorf("no events to analyze")
	}
	
	p.log.Debug("Analyzing events with OpenAI")
	
	// Format events for the AI
	prompt := formatEventsForAnalysis(events)
	
	// Create OpenAI request
	req := openai.ChatCompletionRequest{
		Model:       p.model,
		Temperature: p.temperature,
		MaxTokens:   p.maxTokens,
		Messages: []openai.ChatCompletionMessage{
			{
				Role:    openai.ChatMessageRoleSystem,
				Content: p.systemPrompt,
			},
			{
				Role:    openai.ChatMessageRoleUser,
				Content: prompt,
			},
		},
	}
	
	// Call OpenAI API
	resp, err := p.client.CreateChatCompletion(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("OpenAI API error: %w", err)
	}
	
	// Parse the response
	if len(resp.Choices) == 0 {
		return nil, fmt.Errorf("no response from OpenAI")
	}
	
	// This is a simplified implementation - in a real system,
	// you would parse the AI response more carefully and extract
	// structured fields
	analysis := resp.Choices[0].Message.Content
	
	// For this example, we'll create a simple enriched event
	enrichedEvent := &models.EnrichedEvent{
		ID:             generateID(),
		OriginalEvents: events,
		Summary:        analysis,
		Severity:       determineSeverity(events),
		Recommendation: "Based on AI analysis: " + analysis,
		CreatedAt:      time.Now().UTC(),
		ConfidenceScore: 0.85, // In a real system, extract this from the AI response
	}
	
	return enrichedEvent, nil
}

// Close cleans up resources
func (p *Provider) Close() error {
	// No cleanup needed for OpenAI client
	return nil
}

// Helper functions

// generateID creates a unique ID for the enriched event
func generateID() string {
	return fmt.Sprintf("%x", time.Now().UnixNano())
}

// determineSeverity determines the severity based on the events
func determineSeverity(events []models.FalcoEvent) string {
	// Simple implementation - use highest severity from events
	highestSeverity := "Low"
	
	for _, event := range events {
		if event.Priority == "Critical" {
			return "Critical"
		} else if event.Priority == "Warning" && highestSeverity != "Critical" {
			highestSeverity = "Medium"
		}
	}
	
	return highestSeverity
}

// formatEventsForAnalysis formats the events for the AI prompt
func formatEventsForAnalysis(events []models.FalcoEvent) string {
	prompt := "Analyze the following security events:\n\n"
	
	for i, event := range events {
		prompt += fmt.Sprintf("Event %d:\n", i+1)
		prompt += fmt.Sprintf("  Output: %s\n", event.Output)
		prompt += fmt.Sprintf("  Priority: %s\n", event.Priority)
		prompt += fmt.Sprintf("  Rule: %s\n", event.Rule)
		prompt += fmt.Sprintf("  Source: %s\n", event.Source)
		prompt += fmt.Sprintf("  Time: %s\n", event.Time)
		prompt += "  Fields:\n"
		
		for k, v := range event.OutputFields {
			prompt += fmt.Sprintf("    %s: %v\n", k, v)
		}
		
		prompt += "\n"
	}
	
	prompt += "Please analyze these events and determine if they represent a security threat. " +
		"If they do, provide a summary of the threat, its severity, and recommended actions."
	
	return prompt
}

// Default system prompt for security event analysis
const defaultSystemPrompt = `You are a cybersecurity AI assistant specialized in analyzing security events.
Your task is to:
1. Analyze the security events provided
2. Determine if they represent a real security threat or false positive
3. Identify any patterns or correlations between events
4. Provide a concise summary of the threat (if real)
5. Rate the severity as Low, Medium, High, or Critical
6. Recommend specific actions to mitigate the threat
7. Assign a confidence score (0.0-1.0) for your analysis

Focus on actionable insights and be precise in your recommendations.` 