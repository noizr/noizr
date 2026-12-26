package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"noizr/pkg/ai"
	"noizr/pkg/circuitbreaker"
	"noizr/pkg/config"
	"noizr/pkg/inventory"
	"noizr/pkg/models"
	"noizr/pkg/store"
)

// fakeAI answers with a fixed confidence, or with err when set
type fakeAI struct {
	err        error
	confidence float64
	benign     bool
	batches    []int
	findings   *inventory.Findings // of the last request
}

func (f *fakeAI) AnalyzeEvents(_ context.Context, events []models.FalcoEvent, findings *inventory.Findings) (*models.Verdict, error) {
	f.batches = append(f.batches, len(events))
	f.findings = findings
	if f.err != nil {
		return nil, f.err
	}
	return &models.Verdict{IsThreat: !f.benign, Severity: "High", Confidence: f.confidence, Summary: "S"}, nil
}

func (f *fakeAI) Close() error { return nil }

func newProcessor(t *testing.T, provider ai.Provider) *Processor {
	t.Helper()
	redisStore, err := store.NewRedisStore(miniredis.RunT(t).Addr(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Forwarder.Enabled = true
	cfg.ProcessorSettings.MinConfidenceScore = 0.7
	cfg.ProcessorSettings.CorrelationTimeframeMinutes = 5
	cfg.ProcessorSettings.IdleProcessingThresholdSeconds = 60
	cfg.ProcessorSettings.RepeatWindowMinutes = 60
	return restarted(&Processor{store: redisStore, ai: provider, cfg: cfg})
}

// restarted returns a processor as it is after a restart: same Redis, no memory
func restarted(p *Processor) *Processor {
	return &Processor{store: p.store, ai: p.ai, cfg: p.cfg,
		breaker: circuitbreaker.New(100, time.Minute, 1), workloads: map[string]*WorkloadEvents{}}
}

// receive puts n different events of one container through Redis into the processor
func receive(t *testing.T, p *Processor, n int) {
	t.Helper()
	events := make([]models.FalcoEvent, n)
	for i := range events {
		events[i] = models.FalcoEvent{Rule: "R", Priority: "Critical",
			OutputFields: map[string]interface{}{"container.id": "c1", "proc.name": fmt.Sprint(i)}}
	}
	receiveEvents(t, p, events...)
}

func receiveEvents(t *testing.T, p *Processor, events ...models.FalcoEvent) {
	t.Helper()
	ctx := context.Background()
	n := len(events)
	for _, event := range events {
		if err := p.store.AddRawEvent(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	for read := 0; read < n; {
		events, err := p.store.GetNewEvents(ctx, time.Second)
		if err != nil || len(events) == 0 {
			t.Fatalf("read %d of %d events: %v", read, n, err)
		}
		read += len(events)
		p.collect(events, time.Now())
	}
}

func processIdle(p *Processor) {
	p.processDue(context.Background(), time.Now().Add(time.Minute))
}

func expectQueues(t *testing.T, p *Processor, wantRaw, wantEnriched int64) {
	t.Helper()
	raw, enriched, err := p.store.QueueSizes(context.Background())
	if err != nil || raw != wantRaw || enriched != wantEnriched {
		t.Fatalf("queues: raw %d, enriched %d (err %v), want %d and %d", raw, enriched, err, wantRaw, wantEnriched)
	}
}

func TestThreatIsQueuedAndEventsAreFinished(t *testing.T) {
	provider := &fakeAI{confidence: 0.9}
	p := newProcessor(t, provider)
	receive(t, p, 3)

	p.processDue(context.Background(), time.Now())
	expectQueues(t, p, 3, 0) // neither idle nor at the end of the window

	processIdle(p)
	expectQueues(t, p, 0, 1)
	if len(p.workloads) != 0 || len(provider.batches) != 1 {
		t.Fatalf("workloads %v, batches %v", p.workloads, provider.batches)
	}
}

func onlyAlert(t *testing.T, p *Processor) models.Alert {
	t.Helper()
	alerts, err := p.store.ListAlertsWithEvents(context.Background(), 0)
	if err != nil || len(alerts) != 1 {
		t.Fatalf("alerts %+v, err %v", alerts, err)
	}
	return alerts[0]
}

func TestUnforwardedVerdictsStayInHistory(t *testing.T) {
	for want, provider := range map[string]*fakeAI{
		models.OutcomeLowConfidence: {confidence: 0.5},
		models.OutcomeBenign:        {confidence: 0.9, benign: true},
	} {
		p := newProcessor(t, provider)
		receive(t, p, 1)
		processIdle(p)
		expectQueues(t, p, 0, 0)
		if alert := onlyAlert(t, p); alert.Outcome != want || alert.Status != models.StatusOpen || alert.Summary != "S" {
			t.Errorf("unexpected alert %+v, want %s", alert, want)
		}
	}
}

func shell(node, container string, pid int) models.FalcoEvent {
	return models.FalcoEvent{Rule: "Shell", Cluster: "prod", Hostname: node, Time: fmt.Sprint("t", pid),
		OutputFields: map[string]interface{}{"container.id": container, "proc.name": "sh",
			"proc.pid": float64(pid), "evt.time": float64(pid)}}
}

func TestRepeatsAreMergedAndCounted(t *testing.T) {
	provider := &fakeAI{confidence: 0.9}
	p := newProcessor(t, provider)
	for round := 0; round < 2; round++ { // the second round arrives after the analysis
		for i := 0; i < 250; i++ {
			receiveEvents(t, p, shell("node-a", "c1", i))
		}
		processIdle(p)
	}
	expectQueues(t, p, 0, 1)
	if fmt.Sprint(provider.batches) != "[1]" {
		t.Fatalf("batches %v", provider.batches)
	}
	alert := onlyAlert(t, p)
	if alert.EventCount != 500 || alert.OriginalEvents[0].Count != 250 || alert.OriginalEvents[0].LastTime != "t249" {
		t.Fatalf("unexpected alert %+v", alert)
	}
}

func TestRepeatsOfResolvedAlertAreAnalyzedAgain(t *testing.T) {
	provider := &fakeAI{confidence: 0.9}
	p := newProcessor(t, provider)
	receiveEvents(t, p, shell("node-a", "c1", 1))
	processIdle(p)
	err := p.store.SetAlertStatus(context.Background(), onlyAlert(t, p).ID, models.StatusResolved, "admin", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	receiveEvents(t, p, shell("node-a", "c1", 2))
	processIdle(p)
	if len(provider.batches) != 2 {
		t.Fatalf("batches %v", provider.batches)
	}
}

func TestMachinesAreKeptApart(t *testing.T) {
	provider := &fakeAI{confidence: 0.9}
	p := newProcessor(t, provider)
	receiveEvents(t, p, shell("node-a", "host", 1), shell("node-b", "host", 1))
	processIdle(p)
	alerts, err := p.store.ListAlerts(context.Background(), 0)
	if err != nil || len(alerts) != 2 {
		t.Fatalf("alerts %+v, err %v", alerts, err)
	}
	for _, alert := range alerts {
		if len(alert.Nodes) != 1 || alert.Cluster != "prod" || alert.Workload != "prod/host:"+alert.Nodes[0] {
			t.Errorf("unexpected alert %+v", alert)
		}
	}
}

func TestEventsSurviveOutageAndRestart(t *testing.T) {
	provider := &fakeAI{confidence: 0.9, err: errors.New("outage")}
	p := newProcessor(t, provider)
	receive(t, p, 250)
	processIdle(p)
	expectQueues(t, p, 250, 0)

	p = restarted(p)
	events, err := p.store.GetUnfinishedEvents(context.Background())
	if err != nil || len(events) != 250 {
		t.Fatalf("recovered %d events: %v", len(events), err)
	}
	p.collect(events, time.Now())
	provider.err, provider.batches = nil, nil
	for i := 0; i < 3; i++ {
		processIdle(p)
	}
	expectQueues(t, p, 0, 3)
	if fmt.Sprint(provider.batches) != "[100 100 50]" {
		t.Fatalf("batches %v", provider.batches)
	}
}

func TestUnanalyzableEventsArePassedOn(t *testing.T) {
	p := newProcessor(t, &fakeAI{err: fmt.Errorf("%w: gibberish", ai.ErrUnanalyzable)})
	receive(t, p, 2)
	processIdle(p)
	expectQueues(t, p, 0, 1)

	raw, err := p.store.PopEnrichedEvent(context.Background(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var event models.EnrichedEvent
	if err := json.Unmarshal([]byte(raw), &event); err != nil {
		t.Fatal(err)
	}
	if event.Severity != "Critical" || event.ConfidenceScore != 0 || len(event.OriginalEvents) != 2 {
		t.Fatalf("unexpected event %+v", event)
	}
}

func TestQueueIsLimitedWithoutForwarder(t *testing.T) {
	p := newProcessor(t, &fakeAI{})
	for i := 0; i < 5; i++ {
		if err := p.store.SaveResult(context.Background(), store.Result{Forward: true, QueueLimit: 3}); err != nil {
			t.Fatal(err)
		}
	}
	expectQueues(t, p, 0, 3)
}

func TestAlertCarriesVulnerabilities(t *testing.T) {
	provider := &fakeAI{confidence: 0.9}
	p := newProcessor(t, provider)
	ctx := context.Background()
	_, err := p.store.SaveContainers(ctx, "prod", &inventory.Containers{Containers: []inventory.Container{
		{ID: "0123456789abcdef", Name: "nginx", Namespace: "shop", OwnerKind: "Deployment", OwnerName: "web", Image: "nginx:1.25", ImageKey: "k"}}})
	if err != nil {
		t.Fatal(err)
	}
	image := &inventory.Image{Summary: inventory.Summary{Key: "k"}, Vulnerabilities: []inventory.Vulnerability{
		{ID: "CVE-1", Severity: "High", Package: "bash", System: true}}}
	image.Normalize()
	if err := p.store.SaveImage(ctx, "prod", image); err != nil {
		t.Fatal(err)
	}
	receiveEvents(t, p, models.FalcoEvent{Rule: "Shell", Cluster: "prod", OutputFields: map[string]interface{}{
		"container.id": "0123456789ab", "proc.name": "bash", "proc.exepath": "/bin/bash"}})
	processIdle(p)

	alert := onlyAlert(t, p)
	if f := alert.Vulnerabilities; f == nil || f.Image != "nginx:1.25" || len(f.Involved) != 1 || alert.Target != "shop/Deployment/web/nginx" {
		t.Fatalf("alert %+v", alert)
	}
	if provider.findings == nil || provider.findings.Counts.High != 1 {
		t.Fatalf("the AI got %+v", provider.findings)
	}
}
