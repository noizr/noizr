package inventory

import (
	"path"
	"regexp"
	"strings"
	"time"
)

// shortID is how many characters of a container's ID Falco reports
const shortID = 12

func shorten(id string) string { return id[:min(len(id), shortID)] }

// Place is what an event says about where it happened
type Place struct {
	ContainerID, Namespace, Pod, Container, Repository, Tag string
}

// Index finds the container of an event
type Index struct {
	byID    map[string]*Container
	byName  map[string]*Container
	byImage map[string]*Container
}

// NewIndex prepares containers for searching
func NewIndex(containers []Container) *Index {
	index := &Index{byID: map[string]*Container{}, byName: map[string]*Container{}, byImage: map[string]*Container{}}
	for i := range containers {
		c := &containers[i]
		if c.ID != "" {
			index.byID[shorten(c.ID)] = c
		}
		index.byName[c.Namespace+"/"+c.Pod+"/"+c.Name] = c
		index.byImage[c.Namespace+"/"+c.Name+"/"+NormalizeImage(c.Image)] = c
	}
	return index
}

// Find returns the container of an event, or nil. A container that is gone is
// found through another one with the same name and image in its namespace.
func (x *Index) Find(p Place) *Container {
	if p.ContainerID != "" && p.ContainerID != "host" {
		if c := x.byID[shorten(p.ContainerID)]; c != nil {
			return c
		}
	}
	if p.Namespace == "" || p.Container == "" {
		return nil
	}
	if c := x.byName[p.Namespace+"/"+p.Pod+"/"+p.Container]; c != nil {
		return c
	}
	if p.Repository == "" {
		return nil
	}
	image := p.Repository
	if p.Tag != "" {
		image += ":" + p.Tag
	}
	return x.byImage[p.Namespace+"/"+p.Container+"/"+NormalizeImage(image)]
}

// NormalizeImage spells out what an image reference leaves out, as in
// docker.io/library/nginx:latest for nginx. A digest replaces the tag.
func NormalizeImage(image string) string {
	name, digest, _ := strings.Cut(image, "@")
	tag := "latest"
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name, tag = name[:i], name[i+1:]
	}
	registry, rest, found := strings.Cut(name, "/")
	if !found || (!strings.ContainsAny(registry, ".:") && registry != "localhost") {
		registry, rest = "docker.io", name
	}
	if registry == "index.docker.io" || registry == "registry-1.docker.io" {
		registry = "docker.io"
	}
	if registry == "docker.io" && !strings.Contains(rest, "/") {
		rest = "library/" + rest
	}
	if digest != "" {
		return registry + "/" + rest + "@" + digest
	}
	return registry + "/" + rest + ":" + tag
}

// packageSuffix is what distributions add to the name of a program's package
var packageSuffix = regexp.MustCompile(`(?:-(?:minimal|base|core|bin|binary|common|server|client|clients|cli|full|tools))+$`)

var versionSuffix = regexp.MustCompile(`^[0-9.]+$`)

// Affects reports whether a program is part of the vulnerable package. The path
// decides where the scanner names one. For packages of the operating system it
// only knows the name, so a package that is called like the program counts. Flaws
// in libraries that a program merely uses are not found this way.
func (v *Vulnerability) Affects(p *Process) bool {
	exe := strings.TrimPrefix(p.Exe, "/")
	file := strings.TrimPrefix(v.Path, "/")
	if file != "" && !v.System {
		if file == exe {
			return true
		}
		// Java runs archives, which hold more archives
		if i := strings.Index(file, ".jar"); i > 0 {
			return strings.Contains(p.Cmdline, "/"+file[:i+len(".jar")])
		}
		return false
	}
	if !v.System {
		return false
	}

	program := path.Base(p.Exe)
	if p.Exe == "" {
		program = p.Name
	}
	name := packageSuffix.ReplaceAllString(v.Package, "")
	if program == "" || name == "" {
		return false
	}
	if program == name {
		return true
	}
	// python3.11 is in python3.11 or python3
	for _, pair := range [][2]string{{program, name}, {name, program}} {
		if rest, found := strings.CutPrefix(pair[0], pair[1]); found && versionSuffix.MatchString(rest) {
			return true
		}
	}
	return false
}

// Findings are the vulnerabilities behind an alert
type Findings struct {
	Image     string    `json:"image"`
	ScannedAt time.Time `json:"scannedAt"`
	OS        string    `json:"os,omitempty"`
	EndOfLife bool      `json:"endOfLife,omitempty"`
	Counts    Counts    `json:"counts"`
	Fixable   Counts    `json:"fixable"`
	// Involved are vulnerabilities in the programs that alerted, Others the most
	// urgent ones in the rest of the image
	Involved []Vulnerability `json:"involved"`
	Others   []Vulnerability `json:"others"`
}

const (
	maxInvolved = 20
	maxOthers   = 10
)

// FindingsFor picks what matters about an image for the given processes
func FindingsFor(image *Image, processes []Process) *Findings {
	if image == nil {
		return nil
	}
	f := &Findings{Image: image.Key, ScannedAt: image.ScannedAt, OS: image.OS, EndOfLife: image.EndOfLife,
		Counts: image.Counts, Fixable: image.Fixable, Involved: []Vulnerability{}, Others: []Vulnerability{}}
	for _, v := range image.Vulnerabilities {
		affected := false
		for i := range processes {
			if v.Affects(&processes[i]) {
				affected = true
				break
			}
		}
		switch {
		case affected && len(f.Involved) < maxInvolved:
			f.Involved = append(f.Involved, v)
		case !affected && len(f.Others) < maxOthers && severityRank[v.Severity] >= severityRank[High]:
			f.Others = append(f.Others, v)
		}
	}
	return f
}
