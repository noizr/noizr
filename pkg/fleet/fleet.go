// Package fleet holds what an agent and noizr tell each other about the Falco
// installation of a cluster.
package fleet

import (
	"encoding/json"
	"regexp"
	"time"
)

// SyncPath is where agents report their state and receive the rules to run
const SyncPath = "/api/agent/sync"

// RulesfileName is the rules file that holds the exceptions in every cluster
const RulesfileName = "noizr-tuning"

var clusterName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidClusterName reports whether name can identify a cluster
func ValidClusterName(name string) bool { return clusterName.MatchString(name) }

// Report is what an agent sees in its cluster
type Report struct {
	AgentVersion string `json:"agentVersion"`
	// OperatorInstalled says whether the Falco operator's resources exist
	OperatorInstalled bool       `json:"operatorInstalled"`
	Instances         []Instance `json:"instances"`
	Nodes             []Node     `json:"nodes"`
	Artifacts         []Artifact `json:"artifacts"`
	Tuning            Tuning     `json:"tuning"`
	// Problems are errors the agent ran into while looking
	Problems []string `json:"problems,omitempty"`
}

// Instance is a Falco resource of the operator
type Instance struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Version   string `json:"version"`
	Available bool   `json:"available"`
	Message   string `json:"message,omitempty"`
}

// Node is a Falco pod and the machine it runs on
type Node struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Version   string `json:"version"`
	Ready     bool   `json:"ready"`
	Restarts  int64  `json:"restarts"`
	Message   string `json:"message,omitempty"`
}

// Artifact is a rules file, plugin or configuration of the operator
type Artifact struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Source    string `json:"source"`
	Priority  int64  `json:"priority"`
	// Installed is "True", "False" or "Unknown"
	Installed string `json:"installed"`
	Message   string `json:"message,omitempty"`
	Managed   bool   `json:"managed"` // by noizr
}

// States of the exceptions in a cluster
const (
	TuningNone       = "none"        // nothing to apply
	TuningPending    = "pending"     // written, not on every node yet
	TuningApplied    = "applied"     // installed and Falco is running
	TuningRolledBack = "rolled_back" // removed, because Falco stopped starting
	TuningError      = "error"       // could not be written
)

// Tuning is the state of the exceptions in a cluster
type Tuning struct {
	Revision string `json:"revision"`
	State    string `json:"state"`
	Message  string `json:"message,omitempty"`
}

// Desired is noizr's answer: the exceptions the cluster should run. An empty
// revision means none.
type Desired struct {
	Revision string          `json:"revision"`
	Rules    json.RawMessage `json:"rules,omitempty"`
}

// Coverage is how much noizr sees of what runs in a cluster
type Coverage struct {
	// ScannerInstalled says whether Trivy Operator is there
	ScannerInstalled bool `json:"scannerInstalled"`
	Containers       int  `json:"containers"`
	// Scanned containers run an image whose vulnerabilities are known
	Scanned int `json:"scanned"`
	Nodes   int `json:"nodes"`
	// ProcessNodes report their processes
	ProcessNodes int      `json:"processNodes"`
	Problems     []string `json:"problems,omitempty"`
}

// Cluster is what noizr knows about a cluster
type Cluster struct {
	Name string `json:"name"`
	// LastSync is when the agent last reported, LastEvent when Falco last did
	LastSync  *time.Time `json:"lastSync,omitempty"`
	LastEvent *time.Time `json:"lastEvent,omitempty"`
	Report    *Report    `json:"report,omitempty"`
	// Desired is the revision the cluster should run
	Desired string `json:"desired"`
	// Exceptions are the IDs of the exceptions in that revision
	Exceptions []string `json:"exceptions"`
	// Blocked maps exceptions that were taken back in this cluster to the reason
	Blocked  map[string]string `json:"blocked,omitempty"`
	Coverage *Coverage         `json:"coverage,omitempty"`
	// Removable is false for the cluster that is set in the configuration
	Removable bool `json:"removable"`

	// Sent holds the exceptions of the last revision handed out, Good those of
	// the last one that worked
	Sent         []string `json:"-"`
	SentRevision string   `json:"-"`
	Good         []string `json:"-"`
}
