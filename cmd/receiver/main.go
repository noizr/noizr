package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"

	"noizr/pkg/app"
	"noizr/pkg/config"
	"noizr/pkg/fleet"
	"noizr/pkg/health"
	"noizr/pkg/inventory"
	"noizr/pkg/logger"
	"noizr/pkg/metrics"
	"noizr/pkg/models"
	"noizr/pkg/redact"
	"noizr/pkg/store"
)

const (
	maxEventSize  = 1 << 20
	maxReportSize = 8 << 20
)

// Receiver accepts events from Falco and reports from agents
type Receiver struct {
	store *store.RedisStore
	cfg   *config.Config
}

func main() {
	cfg, redisStore := app.Start("receiver")
	defer redisStore.Close()

	if cfg.Receiver.AllowAnonymous {
		logger.Logger.Warn("receiver.allow_anonymous is set: anyone who can reach the receiver can send events")
	} else if cfg.Receiver.LocalToken == "" {
		logger.Logger.Warn("receiver.local_token is not set: only clusters added in the console can send events")
	}
	if logger.IsDebug() {
		logger.Logger.Debug("Running in DEBUG mode - full event details will be logged")
	}

	router := app.NewRouter(cfg, health.NewChecker("redis", redisStore.Ping, nil))
	(&Receiver{store: redisStore, cfg: cfg}).register(router)
	app.Serve(cfg, router)
}

func (rc *Receiver) register(router *mux.Router) {
	router.HandleFunc("/api/events/falco", rc.handleFalcoEvent).Methods("POST")
	router.HandleFunc(fleet.SyncPath, rc.handleSync).Methods("POST")
	router.HandleFunc(inventory.ContainersPath, rc.handleContainers).Methods("POST")
	router.HandleFunc(inventory.ImagePath, rc.handleImage).Methods("POST")
	router.HandleFunc(inventory.ProcessesPath, rc.handleProcesses).Methods("POST")
}

// authenticate returns the cluster a request comes from, or "" when it carries no
// valid credentials. They are HTTP basic authentication with the cluster's name
// and token, because the URL is the only place where Falco can hold them.
func (rc *Receiver) authenticate(ctx context.Context, r *http.Request) (string, error) {
	cluster, token, ok := r.BasicAuth()
	if !ok || token == "" || !fleet.ValidClusterName(cluster) {
		return "", nil
	}
	if cluster == rc.cfg.Receiver.LocalCluster {
		local := rc.cfg.Receiver.LocalToken
		if local != "" && subtle.ConstantTimeCompare([]byte(token), []byte(local)) == 1 {
			return cluster, nil
		}
		return "", nil
	}
	valid, err := rc.store.CheckClusterToken(ctx, cluster, token)
	if err != nil || !valid {
		return "", err
	}
	return cluster, nil
}

// authorize answers the request itself and returns "" when it is not allowed
func (rc *Receiver) authorize(w http.ResponseWriter, r *http.Request) string {
	cluster, err := rc.authenticate(r.Context(), r)
	if err != nil {
		logger.Logger.Errorf("Failed to check credentials: %v", err)
		metrics.RecordError("receiver", "store")
		http.Error(w, "Failed to check credentials", http.StatusInternalServerError)
		return ""
	}
	if cluster == "" {
		metrics.RecordError("receiver", "unauthorized")
		w.Header().Set("WWW-Authenticate", `Basic realm="noizr"`)
		http.Error(w, "A cluster name and its token are required", http.StatusUnauthorized)
	}
	return cluster
}

func (rc *Receiver) handleFalcoEvent(w http.ResponseWriter, r *http.Request) {
	log := logger.Logger

	var cluster string
	if _, _, sent := r.BasicAuth(); !sent && rc.cfg.Receiver.AllowAnonymous {
		cluster = rc.cfg.Receiver.LocalCluster
	} else if cluster = rc.authorize(w, r); cluster == "" {
		return
	}

	// Parse the Falco event
	var event models.FalcoEvent
	if !readJSON(w, r, maxEventSize, &event) {
		return
	}
	if strings.TrimSpace(event.Rule) == "" {
		http.Error(w, "The event names no rule", http.StatusBadRequest)
		return
	}
	event.Cluster = cluster
	event.Count, event.LastTime = 0, ""
	redact.Event(&event)

	// Record metrics
	metrics.RecordEventReceived(event.Source, event.Rule)

	if rejectsTuning(&event) {
		log.Warnf("Falco in cluster %s cannot load the exceptions: %s", cluster, event.Output)
		if err := rc.store.RejectTuning(r.Context(), cluster, event.Output); err != nil {
			log.Errorf("Failed to take back the exceptions of cluster %s: %v", cluster, err)
			metrics.RecordError("receiver", "store")
			http.Error(w, "Failed to store event", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]string{"status": "accepted"})
		return
	}

	// Log the event in debug mode
	if logger.IsDebug() {
		prettyJSON, err := json.MarshalIndent(event, "", "  ")
		if err != nil {
			log.Debugf("Received Falco event: %s (could not format JSON)", event.Rule)
		} else {
			log.Debugf("Received Falco event: \n%s", string(prettyJSON))
		}
	} else {
		// Just log a summary in non-debug mode
		log.Infof("Received Falco event: Cluster=%s Rule=%s Priority=%s", cluster, event.Rule, event.Priority)
	}

	// Store the event in Redis
	if err := rc.store.AddRawEvent(r.Context(), event); err != nil {
		log.Errorf("Failed to store event: %v", err)
		metrics.RecordError("receiver", "store")
		http.Error(w, "Failed to store event", http.StatusInternalServerError)
		return
	}
	if err := rc.store.NoteEvent(r.Context(), cluster, event.Rule, time.Now()); err != nil {
		// The event itself is safe
		log.Errorf("Failed to update cluster %s: %v", cluster, err)
		metrics.RecordError("receiver", "store")
	}

	writeJSON(w, map[string]string{"status": "accepted"})
}

// rejectsTuning recognizes Falco's own report that it keeps its old rules because
// it could not load the exceptions. Falco goes on running, so the agent cannot see
// this, but it would not start again with them.
func rejectsTuning(event *models.FalcoEvent) bool {
	return event.Source == "internal" && strings.HasPrefix(event.Rule, "Falco internal:") &&
		strings.Contains(event.Rule, "failure") && strings.Contains(event.Output, fleet.RulesfileName)
}

// handleSync takes an agent's report and answers with the exceptions to run
func (rc *Receiver) handleSync(w http.ResponseWriter, r *http.Request) {
	cluster := rc.authorize(w, r)
	if cluster == "" {
		return
	}
	var report fleet.Report
	if !readJSON(w, r, maxReportSize, &report) {
		return
	}
	desired, err := rc.store.Sync(r.Context(), cluster, &report, time.Now())
	if err != nil {
		logger.Logger.Errorf("Failed to sync cluster %s: %v", cluster, err)
		metrics.RecordError("receiver", "store")
		http.Error(w, "Failed to sync", http.StatusInternalServerError)
		return
	}
	if report.Tuning.State == fleet.TuningRolledBack {
		logger.Logger.Warnf("Cluster %s took back exceptions %s: %s", cluster, report.Tuning.Revision, report.Tuning.Message)
	}
	writeJSON(w, desired)
}

// handleContainers takes the containers of a cluster and answers with the images
// whose scan is missing
func (rc *Receiver) handleContainers(w http.ResponseWriter, r *http.Request) {
	cluster := rc.authorize(w, r)
	if cluster == "" {
		return
	}
	var containers inventory.Containers
	if !readJSON(w, r, maxReportSize, &containers) {
		return
	}
	missing, err := rc.store.SaveContainers(r.Context(), cluster, &containers)
	if err != nil {
		storeFailed(w, "store the containers", cluster, err)
		return
	}
	writeJSON(w, inventory.Wanted{Images: missing})
}

// handleImage takes the scan of an image
func (rc *Receiver) handleImage(w http.ResponseWriter, r *http.Request) {
	cluster := rc.authorize(w, r)
	if cluster == "" {
		return
	}
	var image inventory.Image
	if !readJSON(w, r, maxReportSize, &image) {
		return
	}
	if image.Key == "" {
		http.Error(w, "The scan names no image", http.StatusBadRequest)
		return
	}
	image.Normalize()
	if err := rc.store.SaveImage(r.Context(), cluster, &image); err != nil {
		storeFailed(w, "store an image", cluster, err)
		return
	}
	writeJSON(w, map[string]string{"status": "accepted"})
}

// handleProcesses takes the processes of a machine
func (rc *Receiver) handleProcesses(w http.ResponseWriter, r *http.Request) {
	cluster := rc.authorize(w, r)
	if cluster == "" {
		return
	}
	var processes inventory.Processes
	if !readJSON(w, r, maxReportSize, &processes) {
		return
	}
	if processes.Node == "" {
		http.Error(w, "The report names no machine", http.StatusBadRequest)
		return
	}
	processes.ReportedAt = time.Now().UTC()
	for i := range processes.Processes {
		processes.Processes[i].Cmdline = redact.String(processes.Processes[i].Cmdline)
	}
	if err := rc.store.SaveProcesses(r.Context(), cluster, &processes); err != nil {
		storeFailed(w, "store the processes", cluster, err)
		return
	}
	writeJSON(w, map[string]string{"status": "accepted"})
}

func storeFailed(w http.ResponseWriter, action, cluster string, err error) {
	logger.Logger.Errorf("Failed to %s of cluster %s: %v", action, cluster, err)
	metrics.RecordError("receiver", "store")
	http.Error(w, "Failed to store the report", http.StatusInternalServerError)
}

// readJSON decodes the body, or answers the request and returns false
func readJSON(w http.ResponseWriter, r *http.Request, limit int64, into interface{}) bool {
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(into)
	if err == nil {
		return true
	}
	logger.Logger.Errorf("Failed to parse request to %s: %v", r.URL.Path, err)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(w, "The request is too large", http.StatusRequestEntityTooLarge)
	} else {
		http.Error(w, "Failed to parse the request", http.StatusBadRequest)
	}
	return false
}

func writeJSON(w http.ResponseWriter, value interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		logger.Logger.Debugf("Failed to write response: %v", err)
	}
}
