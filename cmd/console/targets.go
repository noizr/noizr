package main

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"noizr/pkg/inventory"
	"noizr/pkg/models"
	"noizr/pkg/store"
)

// Kinds of targets
const (
	kindContainer = "container"
	kindMachine   = "machine"
)

// maxTargetAlerts limits the alerts whose events are read for one target
const maxTargetAlerts = 20

// target is something that runs: a container with all its replicas, or a machine
// with the processes outside of containers
type target struct {
	Cluster   string `json:"cluster"`
	Key       string `json:"key"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	OwnerKind string `json:"ownerKind,omitempty"`
	OwnerName string `json:"ownerName,omitempty"`
	// Images has more than one entry during an update
	Images []string `json:"images"`
	Nodes  []string `json:"nodes"`
	// Replicas is how many of these containers run
	Replicas int `json:"replicas"`
	// Scan is that of the image with the worst vulnerabilities, nil without any
	Scan *inventory.Summary `json:"scan"`
	// Processes is how many different programs run, nil when nothing reports them
	Processes *int `json:"processes"`
	// OpenAlerts are those to review, Severity is the worst of them
	OpenAlerts int       `json:"openAlerts"`
	Severity   string    `json:"severity,omitempty"`
	LastAlert  time.Time `json:"lastAlert"`

	containers []inventory.Container
	processes  []inventory.Process
	alerts     []models.Alert
	imageKeys  []string
	// scans are those of imageKeys
	scans map[string]inventory.Summary
}

// compareUrgency orders targets: those under attack first, then the most vulnerable
func (t *target) compareUrgency(other *target) int {
	var a, b inventory.Counts
	if t.Scan != nil {
		a = t.Scan.Counts
	}
	if other.Scan != nil {
		b = other.Scan.Counts
	}
	return cmp.Or(cmp.Compare(alertRank[t.Severity], alertRank[other.Severity]), a.Compare(b),
		cmp.Compare(t.OpenAlerts, other.OpenAlerts), strings.Compare(other.Name, t.Name),
		strings.Compare(other.Key, t.Key))
}

var alertRank = map[string]int{"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

// loadTargets collects what runs in a cluster with the alerts about it
func (c *Console) loadTargets(ctx context.Context, cluster string, alerts []models.Alert) ([]*target, error) {
	running, err := c.store.GetContainers(ctx, cluster)
	if err != nil {
		return nil, err
	}
	summaries, err := c.store.ImageSummaries(ctx, cluster)
	if err != nil {
		return nil, err
	}
	machines, err := c.store.ListProcesses(ctx, cluster, time.Now())
	if err != nil {
		return nil, err
	}

	targets := []*target{}
	byKey := map[string]*target{}
	add := func(t *target) *target {
		t.Cluster, t.Images, t.Nodes = cluster, []string{}, []string{}
		byKey[t.Key] = t
		targets = append(targets, t)
		return t
	}

	byID := map[string]*target{}
	for _, container := range running.Containers {
		key := container.Target()
		t := byKey[key]
		if t == nil {
			t = add(&target{Key: key, Kind: kindContainer, Name: container.Name, Namespace: container.Namespace,
				OwnerKind: container.OwnerKind, OwnerName: container.OwnerName})
		}
		byID[container.ID] = t
		t.containers = append(t.containers, container)
		t.Replicas++
		t.Images = appendNew(t.Images, container.Image)
		t.Nodes = appendNew(t.Nodes, container.Node)
		if summary, scanned := summaries[container.ImageKey]; scanned && !slices.Contains(t.imageKeys, container.ImageKey) {
			t.imageKeys = append(t.imageKeys, container.ImageKey)
			if t.scans == nil {
				t.scans = map[string]inventory.Summary{}
			}
			t.scans[container.ImageKey] = summary
			if t.Scan == nil || summary.Counts.Compare(t.Scan.Counts) > 0 {
				t.Scan = &summary
			}
		}
	}

	machine := func(node string) *target {
		if t := byKey[inventory.MachineTarget(node)]; t != nil {
			return t
		}
		t := add(&target{Key: inventory.MachineTarget(node), Kind: kindMachine, Name: node, Replicas: 1})
		t.Nodes = []string{node}
		return t
	}
	reporting := map[string]bool{}
	for _, m := range machines {
		reporting[m.Node] = true
		t := machine(m.Node)
		t.count(nil)
		for _, process := range m.Processes {
			owner := t
			if found := byID[process.ContainerID]; process.ContainerID != "" && found != nil {
				owner = found
			}
			owner.count(&process)
		}
	}
	// An empty list is an answer too, but only from a machine that reports
	for _, t := range targets {
		if slices.ContainsFunc(t.Nodes, func(node string) bool { return reporting[node] }) {
			t.count(nil)
		}
	}

	index := inventory.NewIndex(running.Containers)
	for _, alert := range alerts {
		if alert.Cluster != cluster {
			continue
		}
		key := alertTarget(&alert, index)
		t := byKey[key]
		if node, found := strings.CutPrefix(key, inventory.MachineTarget("")); t == nil && found && node != "" {
			t = machine(node)
		}
		if t == nil {
			continue // it is gone
		}
		t.alerts = append(t.alerts, alert)
		if alert.LastSeen.After(t.LastAlert) {
			t.LastAlert = alert.LastSeen
		}
		if views["review"](&alert) {
			t.OpenAlerts++
			if alertRank[alert.Severity] > alertRank[t.Severity] {
				t.Severity = alert.Severity
			}
		}
	}
	return targets, nil
}

// count adds a process, or only notes that processes are known
func (t *target) count(process *inventory.Process) {
	if t.Processes == nil {
		t.Processes = new(int)
	}
	if process != nil {
		t.processes = append(t.processes, *process)
		*t.Processes++
	}
}

func appendNew(list []string, value string) []string {
	if value == "" || slices.Contains(list, value) {
		return list
	}
	return append(list, value)
}

// alertTarget returns what an alert is about. Alerts from before the container was
// known, or from an earlier version of noizr, are matched now.
func alertTarget(alert *models.Alert, index *inventory.Index) string {
	if alert.Target != "" {
		return alert.Target
	}
	_, id, _ := strings.Cut(alert.Workload, "/container:")
	container := index.Find(inventory.Place{ContainerID: id, Namespace: alert.Namespace, Pod: alert.Pod,
		Container: alert.Container, Repository: alert.Image})
	if container != nil {
		return container.Target()
	}
	if strings.HasPrefix(alert.Workload, alert.Cluster+"/host:") && len(alert.Nodes) > 0 {
		return inventory.MachineTarget(alert.Nodes[0])
	}
	return ""
}

var vulnerabilityID = regexp.MustCompile(`(?i)^(?:CVE|GHSA)-[\w-]+$`)

// Filters of the target list
var shows = map[string]func(*target) bool{
	"":           func(*target) bool { return true },
	"alerts":     func(t *target) bool { return t.OpenAlerts > 0 },
	"vulnerable": func(t *target) bool { return t.Scan != nil && t.Scan.Counts.Critical > 0 },
	"both":       func(t *target) bool { return t.OpenAlerts > 0 && t.Scan != nil && t.Scan.Counts.Critical > 0 },
	"machines":   func(t *target) bool { return t.Kind == kindMachine },
}

func (c *Console) handleTargets(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	clusters, err := c.store.ClusterNames(r.Context())
	if err != nil {
		serverError(w, "list clusters", err)
		return
	}
	alerts, err := c.store.ListAlerts(r.Context(), 0)
	if err != nil {
		serverError(w, "list alerts", err)
		return
	}
	show, ok := shows[query.Get("show")]
	if !ok {
		show = shows[""]
	}
	text := strings.ToLower(strings.TrimSpace(query.Get("q")))

	matching := []*target{}
	containers, scanned := 0, 0
	for _, cluster := range clusters {
		if wanted := query.Get("cluster"); wanted != "" && wanted != cluster {
			continue
		}
		targets, err := c.loadTargets(r.Context(), cluster, alerts)
		if err != nil {
			serverError(w, "list containers", err)
			return
		}
		contains := func(t *target) bool { return t.matches(text) }
		if vulnerabilityID.MatchString(text) {
			affected, err := c.affectedImages(r.Context(), cluster, targets, text)
			if err != nil {
				serverError(w, "search images", err)
				return
			}
			contains = func(t *target) bool {
				return slices.ContainsFunc(t.imageKeys, func(key string) bool { return affected[key] })
			}
		}
		for _, t := range targets {
			for i := range t.containers {
				containers++
				if t.containers[i].ImageKey != "" {
					scanned++
				}
			}
			if show(t) && contains(t) {
				matching = append(matching, t)
			}
		}
	}
	slices.SortStableFunc(matching, func(a, b *target) int { return b.compareUrgency(a) })

	writeJSON(w, map[string]interface{}{
		"targets": matching[:min(len(matching), maxTargets)], "total": len(matching),
		"clusters": clusters, "containers": containers, "scanned": scanned,
	})
}

// maxTargets limits how many targets are listed. The most urgent come first.
const maxTargets = 1000

func (t *target) matches(text string) bool {
	if text == "" {
		return true
	}
	fields := append([]string{t.Key, t.Name}, t.Images...)
	for _, container := range t.containers {
		fields = append(fields, container.Pod)
	}
	for _, process := range t.processes {
		fields = append(fields, process.Name, process.Exe)
	}
	return strings.Contains(strings.ToLower(strings.Join(fields, "\n")), text)
}

// affectedImages returns the images that have a vulnerability
func (c *Console) affectedImages(ctx context.Context, cluster string, targets []*target, id string) (map[string]bool, error) {
	affected := map[string]bool{}
	for _, t := range targets {
		for _, key := range t.imageKeys {
			if _, done := affected[key]; done {
				continue
			}
			image, err := c.store.GetImage(ctx, cluster, key)
			if err != nil {
				return nil, err
			}
			affected[key] = image != nil && slices.ContainsFunc(image.Vulnerabilities, func(v inventory.Vulnerability) bool {
				return strings.EqualFold(v.ID, id)
			})
		}
	}
	return affected, nil
}

// seenProcess is a program that runs now, that alerted, or both
type seenProcess struct {
	inventory.Process
	User string `json:"user,omitempty"`
	// Running is false when it only shows up in alerts
	Running bool `json:"running"`
	// Alerts are the IDs of the alerts about this program
	Alerts []string `json:"alerts"`
	// Counts are the vulnerabilities in the program itself
	Counts inventory.Counts `json:"counts"`
}

// usedVulnerability is a vulnerability with the programs it is in
type usedVulnerability struct {
	inventory.Vulnerability
	UsedBy []string `json:"usedBy,omitempty"`
}

type imageDetail struct {
	inventory.Summary
	Image           string              `json:"image"`
	Vulnerabilities []usedVulnerability `json:"vulnerabilities"`
}

func (c *Console) handleTarget(w http.ResponseWriter, r *http.Request) {
	ctx, query := r.Context(), r.URL.Query()
	alerts, err := c.store.ListAlerts(ctx, 0)
	if err != nil {
		serverError(w, "list alerts", err)
		return
	}
	targets, err := c.loadTargets(ctx, query.Get("cluster"), alerts)
	if err != nil {
		serverError(w, "read container", err)
		return
	}
	at := slices.IndexFunc(targets, func(t *target) bool { return t.Key == query.Get("key") })
	if at < 0 {
		writeError(w, http.StatusNotFound, "This is no longer running.")
		return
	}
	t := targets[at]

	processes, err := c.processesOf(ctx, t)
	if err != nil {
		serverError(w, "read alerts", err)
		return
	}
	images := []imageDetail{}
	for _, key := range t.imageKeys {
		image, err := c.store.GetImage(ctx, t.Cluster, key)
		if err != nil {
			serverError(w, "read image", err)
			return
		}
		if image == nil {
			continue
		}
		detail := imageDetail{Summary: image.Summary, Vulnerabilities: []usedVulnerability{}}
		for _, container := range t.containers {
			if container.ImageKey == key {
				detail.Image = container.Image
			}
		}
		for _, v := range image.Vulnerabilities {
			used := usedVulnerability{Vulnerability: v}
			for i := range processes {
				if v.Affects(&processes[i].Process) {
					used.UsedBy = appendNew(used.UsedBy, programName(&processes[i].Process))
					processes[i].Counts.Add(v.Severity)
				}
			}
			detail.Vulnerabilities = append(detail.Vulnerabilities, used)
		}
		images = append(images, detail)
	}

	shown := t.alerts[:min(len(t.alerts), maxTargetAlerts)]
	if shown == nil {
		shown = []models.Alert{}
	}
	pods := t.containers
	if pods == nil {
		pods = []inventory.Container{}
	}
	writeJSON(w, map[string]interface{}{"target": t, "containers": pods, "images": images,
		"processes": processes, "alerts": shown, "alertCount": len(t.alerts)})
}

func programName(p *inventory.Process) string {
	if p.Exe != "" {
		return path.Base(p.Exe)
	}
	return p.Name
}

// processesOf joins the running processes of a target with those in its alerts.
// The ones that alerted come first.
func (c *Console) processesOf(ctx context.Context, t *target) ([]seenProcess, error) {
	type identity struct {
		name, exe, cmdline string
		uid                int
	}
	processes := []seenProcess{}
	byIdentity := map[identity]int{}
	for _, process := range t.processes { // replicas run the same ones
		id := identity{process.Name, process.Exe, process.Cmdline, process.UID}
		if at, known := byIdentity[id]; known {
			processes[at].Count += process.Count
			processes[at].Deleted = processes[at].Deleted || process.Deleted
			continue
		}
		byIdentity[id] = len(processes)
		processes = append(processes, seenProcess{Process: process, Running: true, Alerts: []string{}})
	}
	for _, summary := range t.alerts[:min(len(t.alerts), maxTargetAlerts)] {
		alert, err := c.store.GetAlert(ctx, summary.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue // removed in the meantime
		}
		if err != nil {
			return nil, err
		}
		for _, activity := range models.Activities(alert.OriginalEvents) {
			at := slices.IndexFunc(processes, func(p seenProcess) bool {
				return p.Name == activity.Name && p.Cmdline == activity.Cmdline &&
					(p.Exe == activity.Exe || p.Exe == "" || activity.Exe == "")
			})
			if at < 0 {
				at = len(processes)
				processes = append(processes, seenProcess{Process: activity.Process, User: activity.User, Alerts: []string{}})
			}
			processes[at].Alerts = appendNew(processes[at].Alerts, alert.ID)
			if processes[at].User == "" {
				processes[at].User = activity.User
			}
		}
	}
	slices.SortStableFunc(processes, func(a, b seenProcess) int {
		return cmp.Or(cmp.Compare(min(len(b.Alerts), 1), min(len(a.Alerts), 1)), cmp.Compare(a.Exe, b.Exe))
	})
	return processes, nil
}
