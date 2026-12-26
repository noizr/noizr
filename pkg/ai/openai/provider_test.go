package openai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"

	"noizr/pkg/ai"
	"noizr/pkg/inventory"
	"noizr/pkg/models"
)

var events = []models.FalcoEvent{{Output: "shell in container", Priority: "Warning", Rule: "Terminal shell"}}

var findings = &inventory.Findings{Image: "nginx:1.25", Counts: inventory.Counts{Critical: 2},
	Involved: []inventory.Vulnerability{{ID: "CVE-2026-1", Severity: "Critical", Package: "bash", Installed: "5.1", Fixed: "5.2"}}}

// analyze runs the provider against a server that answers with the given status
// and message content, and returns the request the server saw
func analyze(t *testing.T, cfg Config, status int, content string) (*models.Verdict, error, map[string]interface{}) {
	t.Helper()
	var request map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&request)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status != http.StatusOK {
			_, _ = io.WriteString(w, `{"error":{"message":"no","type":"error"}}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []interface{}{map[string]interface{}{"message": map[string]string{"role": "assistant", "content": content}}},
		})
	}))
	defer server.Close()

	log := logrus.New()
	log.SetOutput(io.Discard)
	cfg.APIKey, cfg.BaseURL, cfg.Timeout, cfg.MaxTokens = "key", server.URL, 5*time.Second, 100
	event, err := New(cfg, log).AnalyzeEvents(context.Background(), events, findings)
	return event, err, request
}

func TestThreatUsesModelVerdict(t *testing.T) {
	event, err, _ := analyze(t, Config{Model: "gpt-6-luna", ReasoningEffort: "low"}, 200,
		"```json\n"+`{"is_threat":true,"severity":"high","confidence":0.93,"summary":"S","reasoning":"W","recommendation":"R"}`+"\n```")
	if err != nil {
		t.Fatal(err)
	}
	if !event.IsThreat || event.Severity != "High" || event.Confidence != 0.93 || event.Summary != "S" || event.Reasoning != "W" || event.Recommendation != "R" {
		t.Fatalf("unexpected event: %+v", event)
	}
}

func TestBenignVerdict(t *testing.T) {
	verdict, err, _ := analyze(t, Config{Model: "gpt-6-luna"}, 200, `{"is_threat":false,"confidence":0.9,"summary":"cron"}`)
	if err != nil || verdict.IsThreat || verdict.Summary != "cron" {
		t.Fatalf("got %+v, %v", verdict, err)
	}
}

func TestErrorsAreClassified(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		content      string
		unanalyzable bool
	}{
		{"rejected request", 400, "", true},
		{"bad key", 401, "", false},
		{"unknown model", 404, "", false},
		{"rate limit", 429, "", false},
		{"outage", 503, "", false},
		{"prose", 200, "Looks dangerous.", true},
		{"truncated", 200, `{"is_threat":true,"sever`, true},
		{"no verdict", 200, `{"severity":"High","confidence":0.9}`, true},
		{"no confidence", 200, `{"is_threat":true,"severity":"High"}`, true},
		{"confidence out of range", 200, `{"is_threat":true,"severity":"High","confidence":93}`, true},
		{"unknown severity", 200, `{"is_threat":true,"severity":"Bad","confidence":0.9}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err, _ := analyze(t, Config{Model: "gpt-6-luna"}, tt.status, tt.content)
			if err == nil || errors.Is(err, ai.ErrUnanalyzable) != tt.unanalyzable {
				t.Fatalf("err = %v, want unanalyzable %v", err, tt.unanalyzable)
			}
		})
	}
}

func TestTemperatureIsOmittedWhileReasoning(t *testing.T) {
	const benign = `{"is_threat":false,"confidence":1}`
	_, err, request := analyze(t, Config{Model: "gpt-6-luna", ReasoningEffort: "low", Temperature: 0.1}, 200, benign)
	if _, sent := request["temperature"]; err != nil || sent || request["reasoning_effort"] != "low" {
		t.Fatalf("err %v, request %v", err, request)
	}
	_, err, request = analyze(t, Config{Model: "other-model", Temperature: 0.5}, 200, benign)
	if _, sent := request["reasoning_effort"]; err != nil || sent || request["temperature"] != 0.5 {
		t.Fatalf("err %v, request %v", err, request)
	}
}

func TestRequestNamesVulnerabilities(t *testing.T) {
	_, err, request := analyze(t, Config{Model: "m"}, 200, `{"is_threat":false,"confidence":1}`)
	text := fmt.Sprint(request["messages"])
	for _, want := range []string{"nginx:1.25", "2 critical", "CVE-2026-1 (Critical) in bash 5.1, fixed in 5.2", "not evidence of an attack"} {
		if err != nil || !strings.Contains(text, want) {
			t.Errorf("err %v, the request lacks %q: %s", err, want, text)
		}
	}
}
