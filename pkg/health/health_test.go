package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHandler(t *testing.T) {
	up := func(context.Context) error { return nil }
	down := func(context.Context) error { return errors.New("down") }
	aiDown := func() bool { return false }

	for _, tt := range []struct {
		name    string
		checker *Checker
		code    int
		status  string
	}{
		{"healthy", NewChecker("redis", up, nil), http.StatusOK, "healthy"},
		{"AI down does not fail the service", NewChecker("redis", up, aiDown), http.StatusOK, "healthy"},
		{"Redis down", NewChecker("redis", down, aiDown), http.StatusServiceUnavailable, "unhealthy"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			tt.checker.Handler(rec, httptest.NewRequest("GET", "/health", nil))
			var body struct {
				Status     string          `json:"status"`
				Components map[string]bool `json:"components"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("invalid JSON %q: %v", rec.Body, err)
			}
			if rec.Code != tt.code || body.Status != tt.status || rec.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("got %d %+v %v", rec.Code, body, rec.Header())
			}
		})
	}
}
