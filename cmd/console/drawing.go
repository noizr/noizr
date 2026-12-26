package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"noizr/pkg/inventory"
	"noizr/pkg/models"
)

// What a graph shows at most
const (
	maxGraphPrograms  = 8
	maxGraphFindings  = 3 // of each kind for a program
	maxGraphWorkloads = 8
	maxGraphOthers    = 4 // others with the same image
)

// Columns of the map
const (
	columnCluster = iota
	columnTarget
	columnImage
	columnProgram
	columnFinding
)

func clusterID(name string) string { return "cluster/" + name }

// place names a target for people
func (t *target) place() string {
	if t.Kind == kindMachine {
		return t.Name
	}
	return t.Namespace + "/" + t.OwnerName
}

func targetURL(cluster, key string) string {
	id, _ := json.Marshal([]string{cluster, key}) // never fails for strings
	return "#/runtime/" + url.PathEscape(string(id))
}

func (s *search) clusterNode(name string) node {
	n := node{ID: clusterID(name), Kind: nodeCluster, Title: name, Link: "#/clusters"}
	cluster := s.clusters[name]
	if cluster == nil {
		return n
	}
	if cluster.Report != nil {
		ready := 0
		for _, machine := range cluster.Report.Nodes {
			if machine.Ready {
				ready++
			}
		}
		total := len(cluster.Report.Nodes)
		n.Subtitle = "Falco on " + plural(ready, "1 node", "%d nodes")
		if ready < total {
			n.Subtitle = fmt.Sprintf("Falco on %d of %d nodes", ready, total)
		}
		n.Facts = append(n.Facts, fact{Label: "Falco", Value: fmt.Sprintf("Running on %d of %d nodes", ready, total)})
	}
	if cluster.LastSync != nil {
		n.Facts = append(n.Facts, fact{Label: "Last report", Time: cluster.LastSync})
	}
	return n
}

func (t *target) node() node {
	n := node{ID: "target/" + t.Cluster + "/" + t.Key, Kind: nodeMachine, Title: t.place(), Link: targetURL(t.Cluster, t.Key),
		Subtitle: "Machine", Facts: []fact{{Label: "Cluster", Value: t.Cluster}}}
	if t.Kind != kindMachine {
		n.Kind, n.Subtitle = nodeWorkload, plural(t.Replicas, "1 pod", "%d pods")
		n.Facts = append(n.Facts, fact{Label: t.OwnerKind, Value: t.OwnerName}, fact{Label: "Container", Value: t.Name},
			fact{Label: label(len(t.Nodes), "Machine"), Value: strings.Join(t.Nodes, ", ")})
	}
	open := "None"
	if t.OpenAlerts > 0 {
		open = strconv.Itoa(t.OpenAlerts)
	}
	n.Facts = append(n.Facts, fact{Label: "Open alerts", Value: open})
	return n
}

// goneNode stands for what an alert was about if it no longer runs
func goneNode(a *attack) node {
	alert := a.alerts[0]
	name := cmp.Or(alert.Pod, alert.Container)
	if alert.Namespace != "" && name != "" {
		name = alert.Namespace + "/" + name
	}
	if name == "" || name == "host" {
		name = cmp.Or(strings.Join(alert.Nodes, ", "), a.key, "Unknown")
	}
	n := node{ID: "target/" + alert.Cluster + "/" + a.key, Kind: nodeWorkload, Title: name, Subtitle: "Not running now",
		Facts: []fact{{Label: "Cluster", Value: alert.Cluster}}}
	for _, f := range []fact{{Label: "Pod", Value: alert.Pod}, {Label: "Container", Value: alert.Container}, {Label: "Machine", Value: strings.Join(alert.Nodes, ", ")}} {
		if f.Value != "" && f.Value != "host" {
			n.Facts = append(n.Facts, f)
		}
	}
	return n
}

// imageNode describes an image. The summary is nil if it was not scanned.
func imageNode(image string, summary *inventory.Summary) node {
	short := image[strings.LastIndex(image, "/")+1:]
	n := node{ID: "image/" + inventory.NormalizeImage(image), Kind: nodeImage, Title: short, Subtitle: "Not scanned",
		Facts: []fact{{Label: "Image", Value: image, Code: true}}}
	if summary == nil {
		return n
	}
	n.Subtitle = plural(summary.Counts.Critical, "1 critical CVE", "%d critical CVEs")
	if summary.Counts.Critical == 0 {
		n.Subtitle = "No critical CVEs"
	}
	n.Facts = append(n.Facts,
		fact{Label: "CVEs", Value: fmt.Sprintf("%d critical, %d high, %d medium, %d low", summary.Counts.Critical, summary.Counts.High, summary.Counts.Medium, summary.Counts.Low)},
		fact{Label: "Fixable", Value: fmt.Sprintf("%d critical, %d high", summary.Fixable.Critical, summary.Fixable.High)})
	if summary.OS != "" {
		system := summary.OS
		if summary.EndOfLife {
			system += ", gets no more security updates"
		}
		n.Facts = append(n.Facts, fact{Label: "System", Value: system})
	}
	n.Facts = append(n.Facts, fact{Label: "Scanned", Time: &summary.ScannedAt})
	return n
}

func cveNode(v *inventory.Vulnerability) node {
	fix := "no fix yet"
	if v.Fixed != "" {
		fix = "has a fix"
	}
	rating := v.Severity
	if v.Score > 0 {
		rating = strconv.FormatFloat(v.Score, 'f', 1, 64)
	}
	n := node{ID: "cve/" + v.ID, Kind: nodeCVE, Title: v.ID, Subtitle: rating + ", " + fix, Link: v.Link,
		Facts: []fact{{Label: "Severity", Value: v.Severity + strings.TrimSuffix(" "+strconv.FormatFloat(v.Score, 'f', 1, 64), " 0.0")},
			{Label: "Package", Value: strings.TrimSpace(v.Package + " " + v.Installed)}}}
	if v.Title != "" {
		n.Facts = append(n.Facts, fact{Label: "Problem", Value: v.Title})
	}
	n.Facts = append(n.Facts, fact{Label: "Fixed in", Value: cmp.Or(v.Fixed, "No fix yet")})
	return n
}

func alertNode(alert *models.Alert) node {
	n := node{ID: "alert/" + alert.ID, Kind: nodeAlert, Title: "Alert", Subtitle: alert.Severity, Link: "#/alerts/" + alert.ID,
		Facts: []fact{{Label: "What", Value: alert.Summary}}}
	if len(alert.Rules) > 0 {
		n.Title = alert.Rules[0]
		n.Facts = append(n.Facts, fact{Label: label(len(alert.Rules), "Rule"), Value: strings.Join(alert.Rules, ", ")})
	}
	state := "Not reviewed"
	if alert.Status == models.StatusConfirmed {
		state = "Confirmed by " + alert.StatusBy
	}
	judgment := fmt.Sprintf("%s threat, %.0f%% sure", alert.Severity, alert.ConfidenceScore*100)
	if alert.Outcome == models.OutcomeUnanalyzed {
		judgment = "No usable answer"
	}
	lastSeen := alert.LastSeen
	n.Facts = append(n.Facts, fact{Label: "AI", Value: judgment}, fact{Label: "Events", Value: strconv.Itoa(alert.EventCount)},
		fact{Label: "State", Value: state}, fact{Label: "Last seen", Time: &lastSeen})
	return n
}

func userName(name string, uid int) string {
	if name == "" && uid == 0 {
		return "root"
	}
	return cmp.Or(name, "user "+strconv.Itoa(uid))
}

// programNode describes a program. Scope tells programs of different places apart.
func programNode(scope string, p *inventory.Process, user string) node {
	n := node{ID: "program/" + scope + "/" + p.Name + "\n" + p.Exe + "\n" + p.Cmdline, Kind: nodeProgram,
		Title: programName(p), Subtitle: "as " + user, Facts: []fact{}}
	for _, f := range []fact{{Label: "Command", Value: p.Cmdline, Code: true}, {Label: "Program", Value: p.Exe, Code: true}, {Label: "User", Value: user}} {
		if f.Value != "" {
			n.Facts = append(n.Facts, f)
		}
	}
	return n
}

func label(n int, one string) string {
	if n > 1 {
		return one + "s"
	}
	return one
}

func reversed(list []string) []string {
	list = slices.Clone(list)
	slices.Reverse(list)
	return list
}

func moreNode(id, text string, link string) node {
	return node{ID: "more/" + id, Kind: nodeMore, Title: text, Link: link, Facts: []fact{}}
}

// drawAttack draws the way from the cluster through the programs to what they did
// and to their vulnerabilities
func (s *search) drawAttack(r *risk, a *attack) {
	r.graph, r.onMap = newGraph(), newGraph()
	name := a.alerts[0].Cluster
	place := goneNode(a)
	if a.target != nil {
		place = a.target.node()
	}
	cluster := r.graph.add(s.clusterNode(name), 0)
	where := r.graph.add(place, 1)
	r.onMap.add(s.clusterNode(name), columnCluster)
	r.onMap.add(place, columnTarget)
	r.Chain = []link{{nodeCluster, name}, {place.Kind, place.Title}}

	// The image, and what else runs it
	image := ""
	if a.imageName() != "" && place.Kind != nodeMachine {
		var summary *inventory.Summary
		if a.target != nil {
			summary = a.target.Scan
		}
		n := imageNode(a.imageName(), summary)
		image = r.graph.add(n, 2)
		r.onMap.add(n, columnImage)
		others := slices.DeleteFunc(slices.Clone(s.byImage[inventory.NormalizeImage(a.imageName())]), func(t *target) bool { return t == a.target })
		r.graph.connect(r.ID, true, cluster, where, image)
		for _, other := range others[:min(len(others), maxGraphOthers)] {
			n := other.node()
			n.Subtitle = "in " + other.Cluster
			r.graph.connect(r.ID, true, image, r.graph.add(n, 3))
		}
		if left := len(others) - maxGraphOthers; left > 0 {
			r.graph.connect(r.ID, true, image, r.graph.add(moreNode("others", plural(left, "1 more workload", "%d more workloads"), "#/runtime"), 3))
		}
	}

	programs := a.shownPrograms()
	last := 3
	for _, i := range programs {
		last = max(last, a.programs[i].depth+3)
	}
	alerts := map[string]node{}
	for _, alert := range a.alerts {
		alerts[alert.ID] = alertNode(alert)
	}
	drawn := map[string]bool{}
	ids := map[int]string{}
	for _, i := range programs { // parents come before what they started
		p := &a.programs[i]
		n := programNode(where, &p.Process, userName(p.User, p.UID))
		if len(p.Parents) > 0 {
			n.Facts = append(n.Facts, fact{Label: "Started by", Value: strings.Join(reversed(p.Parents), " › ")})
		}
		if running := a.running(&p.Process); running != nil {
			state := "Running"
			if running.Deleted {
				state += ", but its file is gone or was replaced"
			}
			n.Facts = append(n.Facts, fact{Label: "State", Value: state})
		} else if a.target != nil && a.target.Processes != nil {
			n.Facts = append(n.Facts, fact{Label: "State", Value: "Not running now"})
		}
		ids[i] = r.graph.add(n, p.depth+2)
		r.onMap.add(n, columnProgram)

		way := []string{ids[i]}
		for j := p.parent; j >= 0; j = a.programs[j].parent {
			way = append([]string{ids[j]}, way...)
		}
		way = append([]string{cluster, where}, way...)
		r.graph.connect(r.ID, false, way...)
		finding := func(n node, onMap bool) {
			r.graph.connect(r.ID, false, append(slices.Clone(way), r.graph.add(n, last))...)
			if onMap {
				r.onMap.connect(r.ID, false, cluster, where, image, ids[i], r.onMap.add(n, columnFinding))
			}
		}
		for _, id := range p.alerts[:min(len(p.alerts), maxGraphFindings)] {
			// An alert is drawn once, at the first of its programs
			if !drawn[id] {
				drawn[id] = true
				finding(alerts[id], true)
			} else {
				r.onMap.connect(r.ID, false, cluster, where, image, ids[i], alerts[id].ID)
			}
		}
		for _, v := range p.cves[:min(len(p.cves), maxGraphFindings)] {
			finding(cveNode(&v), true)
		}
		if left := len(p.cves) - maxGraphFindings; left > 0 {
			finding(moreNode("cves/"+ids[i], plural(left, "1 more CVE", "%d more CVEs"), place.Link), false)
		}
		for _, file := range p.Files[:min(len(p.Files), maxGraphFindings)] {
			finding(fileNode(file, programName(&p.Process)), false)
		}
	}
	if left := len(a.programs) - len(programs); left > 0 {
		r.graph.connect(r.ID, false, cluster, where, r.graph.add(moreNode("programs", plural(left, "1 more program", "%d more programs"), "#/alerts/"+a.alerts[0].ID), 2))
	}
	if len(programs) == 0 {
		// Not every rule is about a process
		for _, alert := range a.alerts[:min(len(a.alerts), maxGraphFindings)] {
			n := alerts[alert.ID]
			r.graph.connect(r.ID, false, cluster, where, r.graph.add(n, last))
			r.onMap.connect(r.ID, false, cluster, where, r.onMap.add(n, columnFinding))
		}
	}
	a.describe(r, programs)
}

// describe completes the chain with the most telling program and finding
func (a *attack) describe(r *risk, programs []int) {
	if len(programs) == 0 {
		if rules := a.alerts[0].Rules; len(rules) > 0 {
			r.Chain = append(r.Chain, link{nodeAlert, rules[0]})
		}
		return
	}
	best := programs[0]
	for _, i := range programs {
		if a.programs[i].critical > a.programs[best].critical {
			best = i
		}
	}
	p := &a.programs[best]
	if p.parent >= 0 {
		r.Chain = append(r.Chain, link{nodeProgram, programName(&a.programs[p.parent].Process)})
	}
	r.Chain = append(r.Chain, link{nodeProgram, programName(&p.Process)})
	switch {
	case p.critical > 0:
		r.Chain = append(r.Chain, link{nodeCVE, p.cves[0].ID})
	case len(p.Files) > 0:
		n := fileNode(p.Files[0], "")
		r.Chain = append(r.Chain, link{n.Kind, n.Title})
	}
}

// shownPrograms picks the programs to draw, each after the one that started it
func (a *attack) shownPrograms() []int {
	order := make([]int, len(a.programs))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(x, y int) int { return cmp.Compare(a.programs[y].critical, a.programs[x].critical) })
	shown := map[int]bool{}
	for _, i := range order {
		way := []int{}
		for j := i; j >= 0 && !shown[j]; j = a.programs[j].parent {
			way = append(way, j)
		}
		if len(shown)+len(way) > maxGraphPrograms {
			continue
		}
		for _, j := range way {
			shown[j] = true
		}
	}
	picked := []int{}
	for i := range a.programs {
		if shown[i] {
			picked = append(picked, i)
		}
	}
	slices.SortStableFunc(picked, func(x, y int) int { return cmp.Compare(a.programs[x].depth, a.programs[y].depth) })
	return picked
}

// fileNode describes a file or connection a program used
func fileNode(name, program string) node {
	n := node{ID: "file/" + name, Kind: nodeFile, Title: name, Subtitle: "File", Facts: []fact{{Label: "File", Value: name, Code: true}}}
	if _, to, found := strings.Cut(name, "->"); found {
		n.Kind, n.Title, n.Subtitle = nodeConnection, to, "Connection"
		n.Facts[0].Label = "Connection"
	}
	if program != "" {
		n.Facts = append(n.Facts, fact{Label: "Used by", Value: program})
	}
	return n
}

// drawExposure draws the way from the clusters to the vulnerabilities of a program.
// One workload leads to its program. Several come together in their image.
func (s *search) drawExposure(r *risk, e *exposure) {
	r.graph, r.onMap = newGraph(), newGraph()
	single := len(e.targets) == 1
	imageOf := imageNode(e.image, &e.summary)
	program := programNode(imageOf.ID, &e.process, userName("", e.process.UID))
	if e.root {
		program.Subtitle = "as root"
	}
	program.Facts = append(program.Facts, fact{Label: "State", Value: "Running"}, fact{Label: "CVEs", Value: plural(len(r.cves), "1 critical", "%d critical")})

	programColumn := columnProgram
	if single {
		programColumn = 2
	}
	image := r.graph.add(imageOf, columnImage)
	r.graph.add(program, programColumn)
	r.onMap.add(imageOf, columnImage)
	r.onMap.add(program, columnProgram)

	findings := []string{}
	for _, v := range e.cves[:min(len(e.cves), 2*maxGraphFindings)] {
		n := cveNode(&v)
		id := r.graph.add(n, programColumn+1)
		if !slices.Contains(findings, id) {
			findings = append(findings, id)
		}
		if single && v.Fixed != "" {
			update := r.graph.add(node{ID: "update/" + v.Package, Kind: nodeUpdate, Title: "Update " + v.Package, Subtitle: "to " + v.Fixed,
				Facts: []fact{{Label: "Package", Value: v.Package}, {Label: "To", Value: v.Fixed}, {Label: "In image", Value: e.image, Code: true}}}, programColumn+2)
			r.graph.connect(r.ID, true, id, update)
		}
	}
	extra := ""
	if left := len(e.cves) - 2*maxGraphFindings; left > 0 {
		extra = r.graph.add(moreNode("cves", plural(left, "1 more CVE", "%d more CVEs"), targetURL(e.targets[0].Cluster, e.targets[0].Key)), programColumn+1)
	}

	for i, t := range e.targets {
		cluster := r.graph.add(s.clusterNode(t.Cluster), columnCluster)
		if i == maxGraphWorkloads {
			rest := r.graph.add(moreNode("workloads", plural(len(e.targets)-i, "1 more workload", "%d more workloads"), "#/runtime"), columnTarget)
			r.graph.connect(r.ID, false, rest, image, program.ID)
		}
		n := t.node()
		if i < maxGraphWorkloads {
			way := []string{cluster, r.graph.add(n, columnTarget), image, program.ID}
			if single {
				r.graph.connect(r.ID, true, cluster, n.ID, image)
				way = []string{cluster, n.ID, program.ID}
			}
			for _, finding := range append(slices.Clone(findings), extra) {
				r.graph.connect(r.ID, false, append(slices.Clone(way), finding)...)
			}
		}
		if i < maxGraphFindings+1 {
			r.onMap.add(s.clusterNode(t.Cluster), columnCluster)
			r.onMap.add(n, columnTarget)
			for j := range min(len(findings), maxGraphFindings) {
				v := slices.IndexFunc(e.cves, func(v inventory.Vulnerability) bool { return "cve/"+v.ID == findings[j] })
				r.onMap.connect(r.ID, false, cluster, n.ID, image, program.ID, r.onMap.add(cveNode(&e.cves[v]), columnFinding))
			}
		}
	}

	r.Chain = []link{{nodeCluster, e.targets[0].Cluster}, {nodeWorkload, e.targets[0].place()}}
	if !single {
		r.Chain = []link{{nodeImage, e.image}, {nodeWorkload, fmt.Sprintf("%d workloads", len(e.targets))}}
	}
	r.Chain = append(r.Chain, link{nodeProgram, e.program}, link{nodeCVE, e.cves[0].ID})
}
