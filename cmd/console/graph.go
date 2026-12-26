package main

import (
	"slices"
	"strings"
	"time"
)

// Kinds of nodes in a graph
const (
	nodeCluster    = "cluster"
	nodeWorkload   = "workload"
	nodeMachine    = "machine"
	nodeImage      = "image"
	nodeProgram    = "program"
	nodeCVE        = "cve"
	nodeAlert      = "alert"
	nodeFile       = "file"
	nodeConnection = "connection"
	nodeUpdate     = "update"
	nodeMore       = "more" // stands for those left out
)

// fact is a line in the details of a node. It has a value or a time.
type fact struct {
	Label string     `json:"label"`
	Value string     `json:"value,omitempty"`
	Time  *time.Time `json:"time,omitempty"`
	// Code is set for commands and paths
	Code bool `json:"code,omitempty"`
}

// node is one thing in a graph
type node struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
	Facts    []fact `json:"facts"`
	// Link leads to the console's page about it
	Link string `json:"link,omitempty"`
	// Column is its place from left to right
	Column int `json:"column"`
}

// route is a way through the graph, from a cluster to a finding. Two nodes are
// connected if they follow each other in a route.
type route struct {
	Risk  string   `json:"risk"`
	Nodes []string `json:"nodes"`
	// Quiet routes show context that is not part of the risk
	Quiet bool `json:"quiet,omitempty"`
}

type graph struct {
	Nodes  []*node `json:"nodes"`
	Routes []route `json:"routes"`

	byID map[string]*node
}

func newGraph() *graph {
	return &graph{Nodes: []*node{}, Routes: []route{}, byID: map[string]*node{}}
}

// add puts a node into a column and returns its ID. Facts that are known already
// are not repeated, other values of the same fact are added to it.
func (g *graph) add(n node, column int) string {
	known := g.byID[n.ID]
	if known == nil {
		n.Column = column
		facts := n.Facts
		n.Facts = []fact{}
		known = &n
		g.byID[n.ID] = known
		g.Nodes = append(g.Nodes, known)
		known.Facts = append(known.Facts, facts...)
		return n.ID
	}
	for _, f := range n.Facts {
		at := slices.IndexFunc(known.Facts, func(other fact) bool { return other.Label == f.Label })
		switch {
		case at < 0:
			known.Facts = append(known.Facts, f)
		case f.Time == nil && !slices.Contains(strings.Split(known.Facts[at].Value, "; "), f.Value):
			known.Facts[at].Value += "; " + f.Value
		}
	}
	return n.ID
}

func (g *graph) connect(risk string, quiet bool, ids ...string) {
	ids = slices.DeleteFunc(ids, func(id string) bool { return id == "" })
	if len(ids) > 1 {
		g.Routes = append(g.Routes, route{Risk: risk, Nodes: ids, Quiet: quiet})
	}
}

// merge adds the nodes and routes of another graph
func (g *graph) merge(other *graph, wanted func(route) bool) {
	for _, r := range other.Routes {
		if !wanted(r) {
			continue
		}
		for _, id := range r.Nodes {
			n := other.byID[id]
			g.add(*n, n.Column)
		}
		g.Routes = append(g.Routes, r)
	}
}
