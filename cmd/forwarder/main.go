package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"noizr/pkg/app"
	"noizr/pkg/config"
	"noizr/pkg/health"
	"noizr/pkg/logger"
	"noizr/pkg/metrics"
	"noizr/pkg/models"
	"noizr/pkg/ocsf"
	"noizr/pkg/store"
)

// Forwarder delivers enriched events to the configured webhook
type Forwarder struct {
	store  *store.RedisStore
	cfg    *config.Config
	client *http.Client
	// retryDelay is the wait before the first retry; it doubles each time
	retryDelay time.Duration
}

func main() {
	cfg, redisStore := app.Start("forwarder")
	defer redisStore.Close()
	log := logger.Logger

	if !cfg.Forwarder.Enabled {
		log.Info("forwarder disabled – exiting")
		return
	}

	go app.Serve(cfg, app.NewRouter(cfg, health.NewChecker("redis", redisStore.Ping, nil)))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	f := &Forwarder{
		store:      redisStore,
		cfg:        cfg,
		client:     &http.Client{Timeout: 10 * time.Second},
		retryDelay: time.Second,
	}
	log.Info("🚚 Forwarder up")
	f.Run(ctx)
	log.Info("Forwarder exiting")
}

// Run delivers events until ctx is canceled. An event leaves Redis only once the
// webhook has accepted it, so a crash can repeat a delivery but not lose one.
func (f *Forwarder) Run(ctx context.Context) {
	log := logger.Logger

	for ctx.Err() == nil {
		err := f.store.RecoverForwarding(ctx)
		if err == nil {
			break
		}
		log.Errorf("Failed to recover undelivered events: %v", err)
		sleep(ctx, time.Second)
	}

	for ctx.Err() == nil {
		raw, err := f.store.PopEnrichedEvent(ctx, time.Second)
		if err != nil {
			if ctx.Err() == nil {
				log.Errorf("redis pop: %v", err)
				metrics.RecordError("forwarder", "store")
				sleep(ctx, time.Second)
			}
			continue
		}
		if raw == "" { // timeout – just loop
			continue
		}
		f.handle(ctx, raw)
	}
}

// handle delivers one event, or puts it back in the queue
func (f *Forwarder) handle(ctx context.Context, raw string) {
	log := logger.Logger

	var evt models.EnrichedEvent
	if err := json.Unmarshal([]byte(raw), &evt); err != nil {
		log.Errorf("Discarding unreadable event: %v", err)
		metrics.RecordError("forwarder", "bad_event")
		f.finish(ctx, raw)
		return
	}

	body := raw
	if f.cfg.Forwarder.Format == config.FormatOCSF {
		finding, err := json.Marshal(ocsf.Finding(&evt))
		if err != nil {
			log.Errorf("Discarding event %s, which OCSF cannot hold: %v", evt.ID, err)
			metrics.RecordError("forwarder", "bad_event")
			f.finish(ctx, raw)
			return
		}
		body = string(finding)
	}

	start := time.Now()
	if err := f.deliver(ctx, evt.ID, body); err != nil {
		if ctx.Err() != nil {
			return // recovered by the next run
		}
		log.Errorf("Failed to forward event %s, back in the queue: %v", evt.ID, err)
		metrics.RecordEventForwarded("failure")
		if err := f.store.RequeueEnrichedEvent(ctx, raw); err != nil {
			log.Errorf("Failed to requeue event %s, it is retried after a restart: %v", evt.ID, err)
		}
		sleep(ctx, 10*f.retryDelay)
		return
	}
	metrics.RecordEventForwarded("success")
	metrics.RecordProcessingDuration("forwarder", time.Since(start).Seconds())
	f.finish(ctx, raw)
	log.Infof("forwarded event %s (severity %s)", evt.ID, evt.Severity)
}

func (f *Forwarder) finish(ctx context.Context, raw string) {
	// Even during shutdown, so that a delivered event is not sent again
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := f.store.FinishForwarding(ctx, raw); err != nil {
		logger.Logger.Errorf("Failed to remove a delivered event, it will be sent again: %v", err)
	}
}

// deliver posts an event, retrying with exponential backoff
func (f *Forwarder) deliver(ctx context.Context, id, body string) error {
	delay := f.retryDelay
	for attempt := 0; ; attempt++ {
		err := f.post(ctx, body)
		if err == nil || attempt >= f.cfg.Forwarder.RetryCount || ctx.Err() != nil {
			return err
		}
		logger.Logger.Warnf("Delivery of event %s failed, retrying in %v: %v", id, delay, err)
		sleep(ctx, delay)
		delay *= 2
	}
}

func (f *Forwarder) post(ctx context.Context, body string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.cfg.Forwarder.URL, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := f.cfg.Forwarder.AuthToken; tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("status %d – %s", resp.StatusCode, b)
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
