// Package inventory describes what runs in a cluster: its containers, the
// processes on its machines and the known vulnerabilities of its images.
package inventory

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// Where agents report. The cluster's agent sends the containers and is told which
// images noizr lacks. It then sends those one by one. The agent on each machine
// sends the processes.
const (
	ContainersPath = "/api/agent/containers"
	ImagePath      = "/api/agent/images"
	ProcessesPath  = "/api/agent/processes"
)

// Container is a running container
type Container struct {
	// ID is the container runtime's, without the runtime's name
	ID        string `json:"id"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Node      string `json:"node"`
	// OwnerKind and OwnerName tell what the pod belongs to, such as a Deployment,
	// or name the pod itself
	OwnerKind string `json:"ownerKind"`
	OwnerName string `json:"ownerName"`
	// Image is as the pod names it. ImageKey refers to its scan, if there is one.
	Image    string `json:"image"`
	ImageKey string `json:"imageKey,omitempty"`
}

// Target identifies the container across restarts and replicas
func (c *Container) Target() string {
	return strings.Join([]string{c.Namespace, c.OwnerKind, c.OwnerName, c.Name}, "/")
}

// MachineTarget identifies a machine, for processes outside of containers
func MachineTarget(node string) string { return "machine/" + node }

// ImageVersion says which scan of an image an agent has
type ImageVersion struct {
	Key     string `json:"key"`
	Version string `json:"version"`
}

// Containers is what the agent sees in its cluster
type Containers struct {
	Containers []Container `json:"containers"`
	// Images are the scanned images among them
	Images []ImageVersion `json:"images"`
	Nodes  []string       `json:"nodes"`
	// ScannerInstalled says whether the resources of Trivy Operator exist
	ScannerInstalled bool     `json:"scannerInstalled"`
	Problems         []string `json:"problems,omitempty"`
}

// Wanted is noizr's answer: the images whose current scan it does not have
type Wanted struct {
	Images []string `json:"images"`
}

// Severities, the worst first
const (
	Critical = "Critical"
	High     = "High"
	Medium   = "Medium"
	Low      = "Low"
	Unknown  = "Unknown"
)

var severityRank = map[string]int{Critical: 4, High: 3, Medium: 2, Low: 1}

// ParseSeverity returns the severity in any case as one of the constants
func ParseSeverity(s string) string {
	for severity := range severityRank {
		if strings.EqualFold(s, severity) {
			return severity
		}
	}
	return Unknown
}

// severityOf rates a vulnerability by its CVSS score, as the standard does, where
// the scanner knows the score but gives no severity. This is common for new ones.
func severityOf(v *Vulnerability) string {
	severity := ParseSeverity(v.Severity)
	switch {
	case severity != Unknown || v.Score <= 0:
		return severity
	case v.Score >= 9:
		return Critical
	case v.Score >= 7:
		return High
	case v.Score >= 4:
		return Medium
	default:
		return Low
	}
}

// Counts are numbers of vulnerabilities by severity
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

// Add counts a vulnerability of the given severity
func (c *Counts) Add(severity string) {
	switch severity {
	case Critical:
		c.Critical++
	case High:
		c.High++
	case Medium:
		c.Medium++
	case Low:
		c.Low++
	default:
		c.Unknown++
	}
}

// Compare orders counts by their worst vulnerabilities
func (c Counts) Compare(other Counts) int {
	return cmp.Or(cmp.Compare(c.Critical, other.Critical), cmp.Compare(c.High, other.High),
		cmp.Compare(c.Medium, other.Medium), cmp.Compare(c.Low, other.Low))
}

// Vulnerability is a known flaw in a package of an image
type Vulnerability struct {
	ID        string  `json:"id"`
	Severity  string  `json:"severity"`
	Score     float64 `json:"score,omitempty"`
	Package   string  `json:"package"`
	Installed string  `json:"installed"`
	// Fixed is the version without the flaw, empty when there is none yet
	Fixed string `json:"fixed,omitempty"`
	Title string `json:"title,omitempty"`
	Link  string `json:"link,omitempty"`
	// System is set for packages of the operating system
	System bool `json:"system,omitempty"`
	// Path is the program or library with the flaw, if the scanner names it
	Path string `json:"path,omitempty"`
}

// Summary describes the scan of an image without its vulnerabilities
type Summary struct {
	Key string `json:"key"`
	// Version changes with every scan
	Version   string    `json:"version"`
	ScannedAt time.Time `json:"scannedAt"`
	OS        string    `json:"os,omitempty"`
	// EndOfLife says that the operating system gets no more fixes
	EndOfLife bool   `json:"endOfLife,omitempty"`
	Counts    Counts `json:"counts"`
	// Fixable counts the vulnerabilities with a fixed version
	Fixable Counts `json:"fixable"`
}

// Image is the scan of an image
type Image struct {
	Summary
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}

const (
	// maxVulnerabilities limits what is kept of one image. The counts are complete.
	maxVulnerabilities = 3000
	maxTitle           = 200
)

// Normalize removes duplicates, sorts the vulnerabilities by urgency and counts them
func (i *Image) Normalize() {
	type identity struct{ id, pkg, installed, path string }
	seen := map[identity]bool{}
	i.Counts, i.Fixable = Counts{}, Counts{}
	kept := []Vulnerability{}
	for _, v := range i.Vulnerabilities {
		id := identity{v.ID, v.Package, v.Installed, v.Path}
		if v.ID == "" || seen[id] {
			continue
		}
		seen[id] = true
		v.Severity = severityOf(&v)
		if title := []rune(v.Title); len(title) > maxTitle {
			v.Title = string(title[:maxTitle]) + "…"
		}
		if !strings.HasPrefix(v.Link, "https://") {
			v.Link = ""
		}
		i.Counts.Add(v.Severity)
		if v.Fixed != "" {
			i.Fixable.Add(v.Severity)
		}
		kept = append(kept, v)
	}
	slices.SortStableFunc(kept, func(a, b Vulnerability) int {
		return cmp.Or(
			cmp.Compare(severityRank[b.Severity], severityRank[a.Severity]),
			compareBool(b.Fixed != "", a.Fixed != ""),
			cmp.Compare(b.Score, a.Score),
			cmp.Compare(b.ID, a.ID), // newer first
			cmp.Compare(a.Package, b.Package))
	})
	i.Vulnerabilities = kept[:min(len(kept), maxVulnerabilities)]
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	default:
		return -1
	}
}

// Process is a program that runs in a container or directly on a machine
type Process struct {
	// ContainerID is empty for processes outside of containers
	ContainerID string `json:"containerId,omitempty"`
	Name        string `json:"name"`
	Exe         string `json:"exe,omitempty"`
	Cmdline     string `json:"cmdline,omitempty"`
	UID         int    `json:"uid"`
	// Count is how many processes are alike
	Count int `json:"count"`
	// Deleted says that the program's file is gone or was replaced since it started
	Deleted bool `json:"deleted,omitempty"`
}

// Processes are those of a machine
type Processes struct {
	Node      string    `json:"node"`
	Processes []Process `json:"processes"`
	// Truncated says that there were too many to send
	Truncated bool `json:"truncated,omitempty"`
	// ReportedAt is set by the receiver
	ReportedAt time.Time `json:"reportedAt"`
}
