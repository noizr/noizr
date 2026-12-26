package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gorilla/mux"

	"noizr/pkg/config"
	"noizr/pkg/fleet"
	"noizr/pkg/inventory"
	"noizr/pkg/store"
	"noizr/pkg/tuning"
)

const event = `{"rule":"Shell","hostname":"node-a","cluster":"forged","output_fields":{"proc.cmdline":"x --token abc"}}`

func setup(t *testing.T) (*Receiver, func(path, user, token, body string) *httptest.ResponseRecorder) {
	t.Helper()
	redisStore, err := store.NewRedisStore(miniredis.RunT(t).Addr(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Receiver.LocalCluster, cfg.Receiver.LocalToken = "local", "secret"
	rc := &Receiver{store: redisStore, cfg: cfg}
	router := mux.NewRouter()
	rc.register(router)
	return rc, func(path, user, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		if user != "" {
			r.SetBasicAuth(user, token)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
}

func TestOnlyKnownClustersCanSend(t *testing.T) {
	rc, send := setup(t)
	token, err := rc.store.AddCluster(context.Background(), "prod")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		user, token string
		want        int
	}{
		{"", "", 401}, {"local", "wrong", 401}, {"local", "", 401}, {"other", "secret", 401},
		{"prod", "secret", 401}, {"local", token, 401}, {"local", "secret", 200}, {"prod", token, 200},
	} {
		for _, path := range []string{"/api/events/falco", fleet.SyncPath, inventory.ContainersPath} {
			if got := send(path, tt.user, tt.token, event).Code; got != tt.want {
				t.Errorf("%s as %q: status %d, want %d", path, tt.user, got, tt.want)
			}
		}
	}

	if err := rc.store.RemoveCluster(context.Background(), "prod"); err != nil {
		t.Fatal(err)
	}
	if got := send("/api/events/falco", "prod", token, event).Code; got != 401 {
		t.Errorf("a removed cluster got status %d", got)
	}

	rc.cfg.Receiver.AllowAnonymous = true
	if got := send("/api/events/falco", "", "", event).Code; got != 200 {
		t.Errorf("anonymous event got status %d", got)
	}
	if got := send(fleet.SyncPath, "", "", "{}").Code; got != 401 {
		t.Errorf("anonymous sync got status %d", got)
	}
}

func TestStoredEventIsAttributedAndMasked(t *testing.T) {
	rc, send := setup(t)
	send("/api/events/falco", "local", "secret", event)
	events, err := rc.store.GetNewEvents(context.Background(), time.Second)
	if err != nil || len(events) != 1 {
		t.Fatalf("events %+v, err %v", events, err)
	}
	if e := events[0]; e.Cluster != "local" || e.Hostname != "node-a" || e.Field("proc.cmdline") != "x --token ***" {
		t.Fatalf("unexpected event %+v", e)
	}
}

func TestRejectsBadEvents(t *testing.T) {
	_, send := setup(t)
	for body, want := range map[string]int{
		"{}": 400, "nonsense": 400,
		`{"rule":"` + strings.Repeat("x", maxEventSize) + `"}`: http.StatusRequestEntityTooLarge,
	} {
		if got := send("/api/events/falco", "local", "secret", body).Code; got != want {
			t.Errorf("status %d, want %d", got, want)
		}
	}
}

// TestExceptionRollout follows exceptions from approval to a cluster and back
func TestExceptionRollout(t *testing.T) {
	rc, send := setup(t)
	ctx := context.Background()
	approve := func(id, rule string) {
		t.Helper()
		err := rc.store.AddException(ctx, tuning.Exception{ID: id, Rule: rule, Status: tuning.StatusActive,
			Conditions: []tuning.Condition{{Field: "proc.name", Op: "=", Value: "sh"}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	sync := func(state, revision string) fleet.Desired {
		t.Helper()
		body, _ := json.Marshal(fleet.Report{Tuning: fleet.Tuning{State: state, Revision: revision}})
		w := send(fleet.SyncPath, "local", "secret", string(body))
		var desired fleet.Desired
		if err := json.Unmarshal(w.Body.Bytes(), &desired); err != nil {
			t.Fatalf("status %d: %v", w.Code, err)
		}
		return desired
	}
	expect := func(d fleet.Desired, present, absent string) {
		t.Helper()
		if !strings.Contains(string(d.Rules), present) || (absent != "" && strings.Contains(string(d.Rules), absent)) {
			t.Fatalf("rules %s, want %s and not %s", d.Rules, present, absent)
		}
	}

	approve("one", "Shell")
	if d := sync(fleet.TuningNone, ""); d.Revision != "" {
		t.Fatalf("a rule that never alerted in the cluster got an exception: %s", d.Rules)
	}
	send("/api/events/falco", "local", "secret", event)
	first := sync(fleet.TuningNone, "")
	expect(first, "noizr_one", "")

	sync(fleet.TuningApplied, first.Revision)
	approve("two", "Shell")
	second := sync(fleet.TuningApplied, first.Revision)
	expect(second, "noizr_two", "")

	third := sync(fleet.TuningRolledBack, second.Revision)
	expect(third, "noizr_one", "noizr_two")
	if third.Revision != first.Revision {
		t.Fatalf("revision %s, want %s", third.Revision, first.Revision)
	}
	clusters, err := rc.store.ListClusters(ctx)
	if err != nil || len(clusters) != 1 || clusters[0].Blocked["two"] == "" || clusters[0].Desired != first.Revision {
		t.Fatalf("clusters %+v, err %v", clusters, err)
	}

	if err := rc.store.Unblock(ctx, "two"); err != nil {
		t.Fatal(err)
	}
	expect(sync(fleet.TuningApplied, first.Revision), "noizr_two", "")

	// Falco itself reports exceptions it cannot load
	send("/api/events/falco", "local", "secret", `{"rule":"Ghost"}`)
	approve("three", "Ghost")
	expect(sync(fleet.TuningApplied, second.Revision), "noizr_three", "")
	send("/api/events/falco", "local", "secret", `{"rule":"Falco internal: hot restart failure","source":"internal",`+
		`"output":"/etc/falco/rules.d/99-03-noizr-tuning-inline.yaml: Invalid\n rule 'Ghost': no rule by that name"}`)
	expect(sync(fleet.TuningPending, ""), "noizr_two", "noizr_three")
}

func TestStoresWhatRuns(t *testing.T) {
	rc, send := setup(t)
	ctx := context.Background()
	for path, body := range map[string]string{
		inventory.ImagePath:     `{"key":"k","version":"1","counts":{"critical":99},"vulnerabilities":[{"id":"CVE-1","severity":"HIGH","link":"javascript:x"}]}`,
		inventory.ProcessesPath: `{"node":"node-a","processes":[{"name":"app","cmdline":"app --token abcdef"}]}`,
	} {
		if w := send(path, "local", "secret", body); w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		if w := send(path, "local", "secret", `{}`); w.Code != 400 {
			t.Errorf("%s without a name: %d", path, w.Code)
		}
	}
	image, err := rc.store.GetImage(ctx, "local", "k")
	if err != nil || image.Counts != (inventory.Counts{High: 1}) || image.Vulnerabilities[0].Link != "" {
		t.Errorf("image %+v, err %v", image, err)
	}
	machines, err := rc.store.ListProcesses(ctx, "local", time.Now())
	if err != nil || len(machines) != 1 || machines[0].Processes[0].Cmdline != "app --token ***" {
		t.Errorf("machines %+v, err %v", machines, err)
	}
}
