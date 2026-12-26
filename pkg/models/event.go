package models

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"noizr/pkg/inventory"
)

// FalcoEvent represents a security event from Falco
type FalcoEvent struct {
	Output   string `json:"output"`
	Priority string `json:"priority"`
	Rule     string `json:"rule"`
	Time     string `json:"time"`
	Source   string `json:"source"`
	// Hostname is the machine Falco ran on
	Hostname     string                 `json:"hostname,omitempty"`
	Tags         []string               `json:"tags,omitempty"`
	OutputFields map[string]interface{} `json:"output_fields"`

	// Cluster is set by the receiver from the sender's credentials
	Cluster string `json:"cluster,omitempty"`
	// Count is how many times the event occurred when repeats were merged, and
	// LastTime is when it last did. Both are empty for a single event.
	Count    int    `json:"count,omitempty"`
	LastTime string `json:"last_time,omitempty"`

	StreamID string `json:"-"` // Used for acknowledgment, not stored in JSON
}

// Occurrences returns how many events this one stands for
func (e *FalcoEvent) Occurrences() int {
	if e.Count > 1 {
		return e.Count
	}
	return 1
}

// Field returns an output field as text, or "" when it is missing or unknown
func (e *FalcoEvent) Field(name string) string {
	var s string
	switch v := e.OutputFields[name].(type) {
	case nil:
		return ""
	case string:
		s = v
	case float64:
		s = strconv.FormatFloat(v, 'f', -1, 64)
	default:
		s = fmt.Sprint(v)
	}
	if s == "<NA>" {
		return ""
	}
	return s
}

// Place returns where the event happened
func (e *FalcoEvent) Place() inventory.Place {
	return inventory.Place{
		ContainerID: e.Field("container.id"),
		Namespace:   e.Field("k8s.ns.name"),
		Pod:         e.Field("k8s.pod.name"),
		Container:   e.Field("container.name"),
		Repository:  e.Field("container.image.repository"),
		Tag:         e.Field("container.image.tag"),
	}
}

// OnMachine reports whether the event comes from a process outside of containers
func (e *FalcoEvent) OnMachine() bool { return e.Field("container.id") == "host" }

// Activity is a process that events are about
type Activity struct {
	inventory.Process
	User string `json:"user,omitempty"`
	// Parents are the processes that started it, the closest first
	Parents []string `json:"parents,omitempty"`
	Rules   []string `json:"rules"`
	// Files are the files and connections it used
	Files []string `json:"files,omitempty"`
}

const maxFiles = 10

// Activities returns the processes that events are about. Processes with the same
// program, command line and user are one.
func Activities(events []FalcoEvent) []Activity {
	activities := []Activity{}
	byKey := map[[3]string]int{}
	for i := range events {
		e := &events[i]
		process := inventory.Process{ContainerID: e.Field("container.id"), Name: e.Field("proc.name"),
			Exe: e.Field("proc.exepath"), Cmdline: e.Field("proc.cmdline")}
		if process.Name == "" && process.Exe == "" {
			continue
		}
		key := [3]string{process.Exe + "|" + process.Name, process.Cmdline, e.Field("user.name")}
		at, known := byKey[key]
		if !known {
			at = len(activities)
			byKey[key] = at
			process.UID, _ = strconv.Atoi(e.Field("user.uid"))
			activity := Activity{Process: process, User: e.Field("user.name"), Rules: []string{}}
			for _, field := range []string{"proc.pname", "proc.aname[2]", "proc.aname[3]", "proc.aname[4]"} {
				if parent := e.Field(field); parent != "" {
					activity.Parents = append(activity.Parents, parent)
				}
			}
			activities = append(activities, activity)
		}
		a := &activities[at]
		a.Count += e.Occurrences()
		if !slices.Contains(a.Rules, e.Rule) {
			a.Rules = append(a.Rules, e.Rule)
		}
		if file := e.Field("fd.name"); file != "" && len(a.Files) < maxFiles && !slices.Contains(a.Files, file) {
			a.Files = append(a.Files, file)
		}
	}
	return activities
}

// Programs returns the processes that events are about, to look for their flaws
func Programs(events []FalcoEvent) []inventory.Process {
	activities := Activities(events)
	programs := make([]inventory.Process, len(activities))
	for i := range activities {
		programs[i] = activities[i].Process
	}
	return programs
}

// volatileFields differ between repeats of the same event
var volatileFields = map[string]bool{
	"evt.num": true, "fd.cport": true, "thread.tid": true, "thread.vtid": true,
	"proc.pid": true, "proc.ppid": true, "proc.vpid": true, "proc.pvpid": true,
	"proc.sid": true, "proc.vpgid": true, "proc.duration": true, "proc.ppid.duration": true,
}

var volatilePrefixes = []string{"evt.time", "evt.rawtime", "evt.datetime", "evt.latency", "evt.deltatime", "evt.reltime"}

// connection matches the name of a network connection, client first
var connection = regexp.MustCompile(`^(.+):\d+->(.+:\d+)$`)

// Fingerprint identifies events that are repeats of each other: the same rule on
// the same machine with the same fields, apart from times and process numbers
func (e *FalcoEvent) Fingerprint() string {
	parts := []string{e.Cluster, e.Hostname, e.Source, e.Rule, e.Priority}
	names := make([]string, 0, len(e.OutputFields))
	for name := range e.OutputFields {
		if !isVolatile(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		value := e.Field(name)
		if name == "fd.name" {
			value = connection.ReplaceAllString(value, "$1->$2")
		}
		parts = append(parts, name, value)
	}
	if len(names) == 0 {
		parts = append(parts, e.Output)
	}
	data, _ := json.Marshal(parts) // never fails for strings
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:16])
}

func isVolatile(field string) bool {
	if volatileFields[field] {
		return true
	}
	for _, prefix := range volatilePrefixes {
		if strings.HasPrefix(field, prefix) {
			return true
		}
	}
	return false
}

// Verdict is the AI's judgment of a group of events
type Verdict struct {
	IsThreat       bool
	Severity       string // empty unless it is a threat
	Confidence     float64
	Summary        string
	Reasoning      string
	Recommendation string
}

// Outcomes of an analysis
const (
	OutcomeThreat        = "threat"         // forwarded
	OutcomeLowConfidence = "low_confidence" // a threat below min_confidence_score
	OutcomeBenign        = "benign"
	OutcomeUnanalyzed    = "unanalyzed" // the AI gave no usable answer; forwarded
)

// EnrichedEvent represents a processed security event with AI analysis
type EnrichedEvent struct {
	ID              string       `json:"id"`
	Summary         string       `json:"summary"`
	Reasoning       string       `json:"reasoning,omitempty"`
	Severity        string       `json:"severity"`
	Recommendation  string       `json:"recommendation"`
	OriginalEvents  []FalcoEvent `json:"originalEvents"`
	CreatedAt       time.Time    `json:"createdAt"`
	ConfidenceScore float64      `json:"confidenceScore"`

	Outcome  string `json:"outcome"`
	Cluster  string `json:"cluster,omitempty"`
	Workload string `json:"workload,omitempty"`
	// Namespace, Pod, Container and Image describe the workload where known
	Namespace string   `json:"namespace,omitempty"`
	Pod       string   `json:"pod,omitempty"`
	Container string   `json:"container,omitempty"`
	Image     string   `json:"image,omitempty"`
	Nodes     []string `json:"nodes,omitempty"`
	// Target is the container across restarts and replicas, or the machine
	Target string `json:"target,omitempty"`
	// Vulnerabilities are those of the image at the time of the alert, nil when it
	// was not scanned
	Vulnerabilities *inventory.Findings `json:"vulnerabilities,omitempty"`
	Rules           []string            `json:"rules,omitempty"`
	// RuleCounts splits the events of the analysis, without later repeats, by rule
	RuleCounts map[string]int `json:"ruleCounts,omitempty"`
	// EventCount counts repeats, which OriginalEvents holds only once
	EventCount int `json:"eventCount"`
}

// Review states of an alert
const (
	StatusOpen          = "open"
	StatusConfirmed     = "confirmed"
	StatusFalsePositive = "false_positive"
	StatusResolved      = "resolved"
)

// Alert is an enriched event in the history, with its review state
type Alert struct {
	EnrichedEvent
	LastSeen time.Time  `json:"lastSeen"`
	Status   string     `json:"status"`
	StatusBy string     `json:"statusBy,omitempty"`
	StatusAt *time.Time `json:"statusAt,omitempty"`
}

// NewEventID creates a unique ID for an enriched event
func NewEventID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // never fails on supported platforms
	return hex.EncodeToString(b)
}

// SeverityFromPriority returns the severity of the most urgent Falco priority
// among the events. It is used when no AI verdict is available.
func SeverityFromPriority(events []FalcoEvent) string {
	names := []string{"Low", "Medium", "High", "Critical"}
	highest := 0
	for _, event := range events {
		level := 0
		switch event.Priority {
		case "Emergency", "Alert", "Critical":
			level = 3
		case "Error":
			level = 2
		case "Warning":
			level = 1
		}
		if level > highest {
			highest = level
		}
	}
	return names[highest]
}
