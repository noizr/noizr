package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"sigs.k8s.io/yaml"

	"noizr/pkg/fleet"
	"noizr/pkg/inventory"
	"noizr/pkg/logger"
	"noizr/pkg/metrics"
	"noizr/pkg/models"
	"noizr/pkg/store"
	"noizr/pkg/tuning"
)

const (
	defaultPage = 50
	maxPage     = 200
	// previewAlerts limits how many alerts an exception is tried on
	previewAlerts = 1000
)

// --- Alerts

// Views of the alert list
var views = map[string]func(*models.Alert) bool{
	"review":    func(a *models.Alert) bool { return a.Status == models.StatusOpen && forwarded(a) },
	"dismissed": func(a *models.Alert) bool { return a.Status == models.StatusOpen && !forwarded(a) },
	"reviewed":  func(a *models.Alert) bool { return a.Status != models.StatusOpen },
	"all":       func(*models.Alert) bool { return true },
}

// forwarded reports whether an alert was sent out, rather than held back by the AI
func forwarded(a *models.Alert) bool {
	return a.Outcome == models.OutcomeThreat || a.Outcome == models.OutcomeUnanalyzed
}

func (c *Console) handleAlerts(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	inView, ok := views[query.Get("view")]
	if !ok {
		inView = views["all"]
	}
	offset, _ := strconv.Atoi(query.Get("offset"))
	limit, _ := strconv.Atoi(query.Get("limit"))
	if limit < 1 || limit > maxPage {
		limit = defaultPage
	}

	all, err := c.store.ListAlerts(r.Context(), 0)
	if err != nil {
		serverError(w, "list alerts", err)
		return
	}
	counts := make(map[string]int, len(views))
	clusters := []string{}
	matching := []models.Alert{}
	for i := range all {
		alert := &all[i]
		if !slices.Contains(clusters, alert.Cluster) {
			clusters = append(clusters, alert.Cluster)
		}
		if !matchesFilter(alert, query.Get("cluster"), query.Get("severity"), query.Get("q")) {
			continue
		}
		for name, contains := range views {
			if contains(alert) {
				counts[name]++
			}
		}
		if inView(alert) {
			matching = append(matching, *alert)
		}
	}
	sort.Strings(clusters)

	total := len(matching)
	start := min(max(offset, 0), total)
	writeJSON(w, map[string]interface{}{
		"alerts": matching[start:min(start+limit, total)], "total": total, "counts": counts, "clusters": clusters,
	})
}

func matchesFilter(a *models.Alert, cluster, severity, text string) bool {
	if (cluster != "" && a.Cluster != cluster) || (severity != "" && a.Severity != severity) {
		return false
	}
	if text = strings.ToLower(strings.TrimSpace(text)); text == "" {
		return true
	}
	fields := []string{a.ID, a.Summary, a.Workload, a.Namespace, a.Pod, a.Container, a.Image}
	fields = append(append(fields, a.Rules...), a.Nodes...)
	return strings.Contains(strings.ToLower(strings.Join(fields, "\n")), text)
}

func (c *Console) handleAlert(w http.ResponseWriter, r *http.Request) {
	alert, err := c.store.GetAlert(r.Context(), mux.Vars(r)["id"])
	if err != nil {
		storeError(w, "read alert", err)
		return
	}
	// What an exception could be made of, for each rule in the alert
	suggestions := map[string][]tuning.Suggestion{}
	for i := range alert.OriginalEvents {
		event := &alert.OriginalEvents[i]
		if _, done := suggestions[event.Rule]; !done {
			suggestions[event.Rule] = tuning.Suggest(event)
		}
	}
	running, err := c.addFindings(r.Context(), alert)
	if err != nil {
		serverError(w, "read container", err)
		return
	}
	writeJSON(w, map[string]interface{}{"alert": alert, "suggestions": suggestions,
		"processes": models.Activities(alert.OriginalEvents), "running": running})
}

// addFindings completes an alert whose container or scan was not known yet when it
// was analyzed. It reports whether what the alert is about still runs.
func (c *Console) addFindings(ctx context.Context, alert *models.Alert) (bool, error) {
	running, err := c.store.GetContainers(ctx, alert.Cluster)
	if err != nil {
		return false, err
	}
	alert.Target = alertTarget(alert, inventory.NewIndex(running.Containers))
	if strings.HasPrefix(alert.Target, inventory.MachineTarget("")) {
		return true, nil
	}
	at := slices.IndexFunc(running.Containers, func(container inventory.Container) bool {
		return container.Target() == alert.Target
	})
	if at < 0 {
		return false, nil
	}
	container := &running.Containers[at]
	if alert.Vulnerabilities == nil && sameImage(alert, container) {
		image, err := c.store.GetImage(ctx, alert.Cluster, container.ImageKey)
		if err != nil {
			return true, err
		}
		if findings := inventory.FindingsFor(image, models.Programs(alert.OriginalEvents)); findings != nil {
			findings.Image = container.Image
			alert.Vulnerabilities = findings
		}
	}
	return true, nil
}

// sameImage reports whether a container still runs the image an alert came from
func sameImage(alert *models.Alert, container *inventory.Container) bool {
	if len(alert.OriginalEvents) == 0 {
		return false
	}
	place := alert.OriginalEvents[0].Place()
	if place.Repository == "" || place.Tag == "" {
		return strings.HasPrefix(container.ID, place.ContainerID) && place.ContainerID != ""
	}
	return inventory.NormalizeImage(place.Repository+":"+place.Tag) == inventory.NormalizeImage(container.Image)
}

func (c *Console) handleAlertStatus(w http.ResponseWriter, r *http.Request) {
	var body struct{ Status string }
	if !readJSON(w, r, &body) {
		return
	}
	switch body.Status {
	case models.StatusOpen, models.StatusConfirmed, models.StatusFalsePositive, models.StatusResolved:
	default:
		writeError(w, http.StatusBadRequest, "Unknown status")
		return
	}
	id := mux.Vars(r)["id"]
	if err := c.store.SetAlertStatus(r.Context(), id, body.Status, userOf(r), time.Now()); err != nil {
		storeError(w, "update alert", err)
		return
	}
	c.risks.forget()
	logger.Logger.Infof("%s marked alert %s as %s", userOf(r), id, body.Status)
	writeJSON(w, struct{}{})
}

// --- Rules and exceptions

// ruleStats sums up the alerts of a rule in a cluster
type ruleStats struct {
	Rule    string `json:"rule"`
	Cluster string `json:"cluster"`
	Alerts  int    `json:"alerts"`
	Events  int    `json:"events"`
	// Dismissed counts alerts the AI held back or a person called false
	Dismissed int       `json:"dismissed"`
	LastSeen  time.Time `json:"lastSeen"`
	// Noisy rules mostly cause dismissed alerts
	Noisy bool `json:"noisy"`
	// Tuned rules have an active exception
	Tuned bool `json:"tuned"`
	// Example is a dismissed alert to draft an exception from
	Example string `json:"example,omitempty"`
}

const (
	noisyShare  = 0.8
	noisyAlerts = 3
	noisyEvents = 50
)

func dismissed(a *models.Alert) bool {
	switch a.Status {
	case models.StatusFalsePositive:
		return true
	case models.StatusConfirmed:
		return false
	}
	return !forwarded(a)
}

// eventsOf returns how many events of an alert belong to a rule. Later repeats are
// only counted for the alert as a whole, so they are split in proportion.
func eventsOf(a *models.Alert, rule string) int {
	analyzed := 0
	for _, count := range a.RuleCounts {
		analyzed += count
	}
	if analyzed == 0 {
		return a.EventCount
	}
	return a.EventCount * a.RuleCounts[rule] / analyzed
}

func (c *Console) handleRules(w http.ResponseWriter, r *http.Request) {
	alerts, err := c.store.ListAlerts(r.Context(), 0)
	if err != nil {
		serverError(w, "list alerts", err)
		return
	}
	exceptions, err := c.store.ListExceptions(r.Context())
	if err != nil {
		serverError(w, "list exceptions", err)
		return
	}

	type key struct{ rule, cluster string }
	byRule := map[key]*ruleStats{}
	stats := []*ruleStats{}
	for i := range alerts { // the latest first
		alert := &alerts[i]
		for _, rule := range alert.Rules {
			k := key{rule, alert.Cluster}
			s := byRule[k]
			if s == nil {
				s = &ruleStats{Rule: rule, Cluster: alert.Cluster, LastSeen: alert.LastSeen}
				byRule[k] = s
				stats = append(stats, s)
			}
			s.Alerts++
			s.Events += eventsOf(alert, rule)
			if dismissed(alert) {
				s.Dismissed++
				if s.Example == "" {
					s.Example = alert.ID
				}
			}
		}
	}
	for _, s := range stats {
		s.Noisy = float64(s.Dismissed) >= noisyShare*float64(s.Alerts) &&
			(s.Alerts >= noisyAlerts || s.Events >= noisyEvents)
		s.Tuned = slices.ContainsFunc(exceptions, func(e tuning.Exception) bool {
			return e.Status == tuning.StatusActive && e.Rule == s.Rule && (e.Cluster == "" || e.Cluster == s.Cluster)
		})
	}
	sort.SliceStable(stats, func(i, j int) bool {
		if stats[i].Noisy != stats[j].Noisy {
			return stats[i].Noisy
		}
		return stats[i].Events > stats[j].Events
	})
	writeJSON(w, map[string]interface{}{"rules": stats})
}

func (c *Console) handleExceptions(w http.ResponseWriter, r *http.Request) {
	exceptions, err := c.store.ListExceptions(r.Context())
	if err != nil {
		serverError(w, "list exceptions", err)
		return
	}
	writeJSON(w, map[string]interface{}{"exceptions": exceptions})
}

// readException reads and checks an exception from the request
func readException(w http.ResponseWriter, r *http.Request) *tuning.Exception {
	var body struct {
		Rule       string
		Conditions []tuning.Condition
		Cluster    string
		Reason     string
		AlertID    string
	}
	if !readJSON(w, r, &body) {
		return nil
	}
	exception := &tuning.Exception{Rule: body.Rule, Conditions: body.Conditions, Cluster: body.Cluster,
		Reason: strings.TrimSpace(body.Reason), AlertID: body.AlertID, Status: tuning.StatusDraft}
	if err := exception.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, sentence(err))
		return nil
	}
	return exception
}

// handlePreview tries an exception on the alert history
func (c *Console) handlePreview(w http.ResponseWriter, r *http.Request) {
	exception := readException(w, r)
	if exception == nil {
		return
	}
	alerts, err := c.store.ListAlertsWithEvents(r.Context(), previewAlerts)
	if err != nil {
		serverError(w, "list alerts", err)
		return
	}

	type example struct {
		ID      string `json:"id"`
		Summary string `json:"summary"`
		Cluster string `json:"cluster"`
	}
	events, matched := 0, 0
	threats := []example{}
	for i := range alerts {
		alert := &alerts[i]
		hit := false
		for j := range alert.OriginalEvents {
			event := &alert.OriginalEvents[j]
			if event.Rule != exception.Rule || (exception.Cluster != "" && event.Cluster != exception.Cluster) {
				continue
			}
			events += event.Occurrences()
			if exception.Matches(event) {
				matched += event.Occurrences()
				hit = true
			}
		}
		if hit && !dismissed(alert) {
			threats = append(threats, example{alert.ID, alert.Summary, alert.Cluster})
		}
	}

	exception.ID = "preview"
	rules, _, err := tuning.Render([]tuning.Exception{*exception})
	if err != nil {
		writeError(w, http.StatusBadRequest, sentence(err))
		return
	}
	text, err := yaml.JSONToYAML(rules)
	if err != nil {
		serverError(w, "render exception", err)
		return
	}
	writeJSON(w, map[string]interface{}{"events": events, "matched": matched, "threats": threats, "yaml": string(text)})
}

func (c *Console) handleCreateException(w http.ResponseWriter, r *http.Request) {
	exception := readException(w, r)
	if exception == nil {
		return
	}
	exception.ID = models.NewEventID()
	exception.CreatedBy = userOf(r)
	exception.CreatedAt = time.Now().UTC()
	if err := c.store.AddException(r.Context(), *exception); err != nil {
		serverError(w, "store exception", err)
		return
	}
	logger.Logger.Infof("%s drafted exception %s for rule %q", userOf(r), exception.ID, exception.Rule)
	writeJSON(w, exception)
}

var errWrongState = errors.New("the exception was changed by someone else, please reload")

func (c *Console) handleApprove(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	// Clusters that took the exception back get another chance
	if err := c.store.Unblock(r.Context(), id); err != nil {
		serverError(w, "unblock exception", err)
		return
	}
	c.changeException(w, r, "approved", func(e *tuning.Exception, now time.Time) error {
		if e.Status == tuning.StatusActive {
			return errWrongState
		}
		e.Status, e.ApprovedBy, e.ApprovedAt, e.DisabledBy, e.DisabledAt = tuning.StatusActive, userOf(r), &now, "", nil
		return nil
	})
}

func (c *Console) handleDisable(w http.ResponseWriter, r *http.Request) {
	c.changeException(w, r, "disabled", func(e *tuning.Exception, now time.Time) error {
		if e.Status != tuning.StatusActive {
			return errWrongState
		}
		e.Status, e.DisabledBy, e.DisabledAt = tuning.StatusDisabled, userOf(r), &now
		return nil
	})
}

func (c *Console) changeException(w http.ResponseWriter, r *http.Request, action string, change func(*tuning.Exception, time.Time) error) {
	now := time.Now().UTC()
	exception, err := c.store.UpdateException(r.Context(), mux.Vars(r)["id"], func(e *tuning.Exception) error { return change(e, now) })
	if err != nil {
		storeError(w, "update exception", err)
		return
	}
	logger.Logger.Infof("%s %s exception %s for rule %q", userOf(r), action, exception.ID, exception.Rule)
	writeJSON(w, exception)
}

func (c *Console) handleDeleteException(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	err := c.store.DeleteException(r.Context(), id, func(e *tuning.Exception) error {
		if e.Status == tuning.StatusActive {
			return errWrongState
		}
		return nil
	})
	if err != nil {
		storeError(w, "delete exception", err)
		return
	}
	logger.Logger.Infof("%s deleted exception %s", userOf(r), id)
	writeJSON(w, struct{}{})
}

// --- Clusters

func (c *Console) handleClusters(w http.ResponseWriter, r *http.Request) {
	clusters, err := c.store.ListClusters(r.Context())
	if err != nil {
		serverError(w, "list clusters", err)
		return
	}
	writeJSON(w, map[string]interface{}{"clusters": clusters})
}

func (c *Console) handleAddCluster(w http.ResponseWriter, r *http.Request) {
	var body struct{ Name string }
	if !readJSON(w, r, &body) {
		return
	}
	if !fleet.ValidClusterName(body.Name) {
		writeError(w, http.StatusBadRequest, "Use up to 63 lower-case letters, digits and dashes for the name")
		return
	}
	if body.Name == c.cfg.Receiver.LocalCluster {
		writeError(w, http.StatusConflict, "The cluster already exists")
		return
	}
	token, err := c.store.AddCluster(r.Context(), body.Name)
	if err != nil {
		storeError(w, "add cluster", err)
		return
	}
	logger.Logger.Infof("%s added cluster %s", userOf(r), body.Name)
	writeJSON(w, map[string]string{"name": body.Name, "token": token})
}

func (c *Console) handleRemoveCluster(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if err := c.store.RemoveCluster(r.Context(), name); err != nil {
		storeError(w, "remove cluster", err)
		return
	}
	c.risks.forget()
	logger.Logger.Infof("%s removed cluster %s", userOf(r), name)
	writeJSON(w, struct{}{})
}

// --- Requests and answers

func readJSON(w http.ResponseWriter, r *http.Request, into interface{}) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestSize)).Decode(into); err != nil {
		writeError(w, http.StatusBadRequest, "The request could not be read")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, value interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		logger.Logger.Debugf("Failed to write response: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func serverError(w http.ResponseWriter, action string, err error) {
	logger.Logger.Errorf("Failed to %s: %v", action, err)
	metrics.RecordError("console", "store")
	writeError(w, http.StatusInternalServerError, "Something went wrong. The console's log has the details.")
}

// storeError answers for an error that may be the request's fault
func storeError(w http.ResponseWriter, action string, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "Not found. It may have been removed.")
	case errors.Is(err, errWrongState), errors.Is(err, store.ErrExists):
		writeError(w, http.StatusConflict, sentence(err))
	default:
		serverError(w, action, err)
	}
}

// sentence turns an error into text for people
func sentence(err error) string {
	text := err.Error()
	return strings.ToUpper(text[:1]) + text[1:] + "."
}
