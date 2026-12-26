package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"noizr/pkg/config"
	"noizr/pkg/models"
	"noizr/pkg/store"
)

// setup returns a forwarder with one queued event and a webhook that fails the
// given number of times before it accepts
func setup(t *testing.T, failures int32) (*Forwarder, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		if calls.Add(1) <= failures {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(webhook.Close)

	redisStore, err := store.NewRedisStore(miniredis.RunT(t).Addr(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := redisStore.SaveResult(context.Background(), store.Result{Alert: models.EnrichedEvent{ID: "id"}, Forward: true}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Forwarder.URL = webhook.URL
	cfg.Forwarder.AuthToken = "token"
	cfg.Forwarder.RetryCount = 2
	return &Forwarder{store: redisStore, cfg: cfg, client: webhook.Client(), retryDelay: time.Millisecond}, &calls
}

func pop(t *testing.T, f *Forwarder) string {
	t.Helper()
	raw, err := f.store.PopEnrichedEvent(context.Background(), 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDeliversAfterRetries(t *testing.T) {
	f, calls := setup(t, 2)
	f.handle(context.Background(), pop(t, f))
	if calls.Load() != 3 {
		t.Fatalf("calls = %d", calls.Load())
	}
	if err := f.store.RecoverForwarding(context.Background()); err != nil {
		t.Fatal(err)
	}
	if raw := pop(t, f); raw != "" {
		t.Fatalf("delivered event is still queued: %s", raw)
	}
}

func TestSendsOCSF(t *testing.T) {
	f, _ := setup(t, 0)
	var got map[string]interface{}
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
	}))
	defer webhook.Close()
	f.cfg.Forwarder.URL = webhook.URL
	f.cfg.Forwarder.Format = config.FormatOCSF

	f.handle(context.Background(), pop(t, f))
	if got["class_uid"] != 2004.0 {
		t.Fatalf("sent %v", got)
	}
}

func TestUndeliveredEventReturnsToQueue(t *testing.T) {
	f, _ := setup(t, 1000)
	f.handle(context.Background(), pop(t, f))
	if pop(t, f) == "" {
		t.Fatal("event was lost")
	}
}

func TestEventSurvivesCrashDuringDelivery(t *testing.T) {
	f, calls := setup(t, 0)
	pop(t, f) // taken, then the forwarder dies

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	for calls.Load() == 0 && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if calls.Load() != 1 {
		t.Fatalf("calls = %d", calls.Load())
	}
}
