package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // the container image may lack time zones

	"github.com/gorilla/mux"

	"noizr/pkg/fleet"
	"noizr/pkg/inventory"
	"noizr/pkg/models"
	"noizr/pkg/store"
)

// A risk is a group of findings that belong together. There are two kinds:
//
//   - An attack: all alerts about a container or machine that wait for a review or
//     were confirmed. It is as severe as its worst alert, and one step more if a
//     program in it has a critical vulnerability.
//   - An exposure: a running program with critical vulnerabilities, wherever its
//     image runs, without such an alert. It is of high severity.
const (
	kindAttack   = "attack"
	kindExposure = "exposure"
)

const (
	// risksMaxAge is how long the risks are reused before they are determined anew
	risksMaxAge = 10 * time.Second
	// maxRisks limits how many risks are listed, maxMapRisks how many the map shows
	maxRisks    = 200
	maxMapRisks = 20
	topRisks    = 5
	chartDays   = 14
)

type risk struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	// Reasons are the facts that make it a risk together
	Reasons  []string `json:"reasons"`
	Clusters []string `json:"clusters"`
	// Chain names what is connected, in short
	Chain []link `json:"chain"`
	// LastSeen is when its alerts last occurred, nil without any
	LastSeen *time.Time `json:"lastSeen,omitempty"`

	// Meaning and Advice explain it. FromAI says whether the AI wrote them.
	meaning string
	advice  []string
	fromAI  bool
	// graph is the page about the risk, onMap its part of the map
	graph, onMap *graph
	cves         map[string]bool
	score        float64
	workloads    int
}

// link is a part of a risk's chain
type link struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

func riskID(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:8])
}

// compareRisks puts the most urgent risk first
func compareRisks(a, b *risk) int {
	lastSeen := func(r *risk) time.Time {
		if r.LastSeen == nil {
			return time.Time{}
		}
		return *r.LastSeen
	}
	return cmp.Or(cmp.Compare(alertRank[b.Severity], alertRank[a.Severity]), strings.Compare(a.Kind, b.Kind),
		cmp.Compare(len(b.Reasons), len(a.Reasons)), lastSeen(b).Compare(lastSeen(a)),
		cmp.Compare(b.score, a.score), cmp.Compare(b.workloads, a.workloads), strings.Compare(a.ID, b.ID))
}

// active reports whether an alert is part of a risk
func active(a *models.Alert) bool {
	return views["review"](a) || a.Status == models.StatusConfirmed
}

// --- Finding the risks

// riskFinder remembers the last risks, and what it took to find them that does not
// change: the events of an alert and what a scan says about a program
type riskFinder struct {
	mu     sync.Mutex
	last   *findings
	alerts map[string]*alertDetail
	scans  map[string]*scanDetail
}

type alertDetail struct {
	programs []models.Activity
	// first is an event of the alert
	first *models.FalcoEvent
	used  bool
}

type scanDetail struct {
	summary inventory.Summary
	// ids are hashes of the vulnerabilities' names
	ids []uint64
	// affected holds the vulnerabilities in the programs looked up so far
	affected map[string][]inventory.Vulnerability
	used     bool
}

// numbers of a cluster
type numbers struct {
	images, programs map[uint64]bool
}

// seenAlert is what the overview counts
type seenAlert struct {
	cluster           string
	created, lastSeen time.Time
	events            int
	forwarded, active bool
}

// findings are all risks at a point in time, the most urgent first
type findings struct {
	at       time.Time
	risks    []*risk
	clusters []string
	numbers  map[string]*numbers
	alerts   []seenAlert
	// blind are clusters that do not report their processes
	blind []string
}

// forget makes the next request determine the risks anew
func (f *riskFinder) forget() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = nil
}

func (c *Console) findRisks(ctx context.Context) (*findings, error) {
	f := &c.risks
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.last != nil && time.Since(f.last.at) < risksMaxAge {
		return f.last, nil
	}
	if f.alerts == nil {
		f.alerts, f.scans = map[string]*alertDetail{}, map[string]*scanDetail{}
	}
	for _, detail := range f.alerts {
		detail.used = false
	}
	for _, detail := range f.scans {
		detail.used = false
	}
	s := &search{Console: c, found: &findings{at: time.Now(), risks: []*risk{}, numbers: map[string]*numbers{}, blind: []string{}},
		clusters: map[string]*fleet.Cluster{}, byImage: map[string][]*target{}}
	if err := s.run(ctx); err != nil {
		return nil, err
	}
	maps.DeleteFunc(f.alerts, func(_ string, detail *alertDetail) bool { return !detail.used })
	maps.DeleteFunc(f.scans, func(_ string, detail *scanDetail) bool { return !detail.used })
	f.last = s.found
	return f.last, nil
}

// search is one run of finding the risks
type search struct {
	*Console
	found    *findings
	clusters map[string]*fleet.Cluster
	targets  []*target
	// byImage finds what else runs an image
	byImage map[string][]*target
}

func (s *search) run(ctx context.Context) error {
	clusters, err := s.store.ListClusters(ctx)
	if err != nil {
		return err
	}
	alerts, err := s.store.ListAlerts(ctx, 0)
	if err != nil {
		return err
	}

	byKey := map[[2]string]*target{}
	indexes := map[string]*inventory.Index{}
	for i := range clusters {
		cluster := &clusters[i]
		s.clusters[cluster.Name] = cluster
		s.found.clusters = append(s.found.clusters, cluster.Name)
		targets, err := s.loadTargets(ctx, cluster.Name, alerts)
		if err != nil {
			return err
		}
		containers, blind := []inventory.Container{}, false
		for _, t := range targets {
			byKey[[2]string{t.Cluster, t.Key}] = t
			containers = append(containers, t.containers...)
			blind = blind || t.Processes == nil
			for _, image := range t.Images {
				name := inventory.NormalizeImage(image)
				s.byImage[name] = append(s.byImage[name], t)
			}
		}
		if blind {
			s.found.blind = append(s.found.blind, cluster.Name)
		}
		indexes[cluster.Name] = inventory.NewIndex(containers)
		s.targets = append(s.targets, targets...)
	}

	attacks := []*attack{}
	attackOf := map[[2]string]*attack{}
	for i := range alerts { // the latest first
		alert := &alerts[i]
		s.found.alerts = append(s.found.alerts, seenAlert{alert.Cluster, alert.CreatedAt, alert.LastSeen, alert.EventCount, forwarded(alert), active(alert)})
		if !slices.Contains(s.found.clusters, alert.Cluster) {
			s.found.clusters = append(s.found.clusters, alert.Cluster)
		}
		if !active(alert) {
			continue
		}
		index := indexes[alert.Cluster]
		if index == nil {
			index = inventory.NewIndex(nil)
		}
		// What is gone by now was attacked all the same
		key := [2]string{alert.Cluster, cmp.Or(alertTarget(alert, index), alert.Workload)}
		a := attackOf[key]
		if a == nil {
			a = &attack{target: byKey[key], key: key[1]}
			attackOf[key] = a
			attacks = append(attacks, a)
		}
		a.alerts = append(a.alerts, alert)
	}
	slices.Sort(s.found.clusters)

	covered := map[string]bool{}
	for _, a := range attacks {
		r, err := s.attackRisk(ctx, a)
		if err != nil {
			return err
		}
		s.found.risks = append(s.found.risks, r)
		for _, p := range a.programs {
			covered[a.alerts[0].Cluster+"\n"+a.key+"\n"+programName(&p.Process)] = true
		}
	}
	exposures, err := s.findExposures(ctx, covered)
	if err != nil {
		return err
	}
	for _, e := range exposures {
		s.found.risks = append(s.found.risks, s.exposureRisk(e))
	}
	slices.SortFunc(s.found.risks, compareRisks)
	return nil
}

// alertDetail returns what the events of an alert say
func (s *search) alertDetail(ctx context.Context, id string) (*alertDetail, error) {
	detail := s.risks.alerts[id]
	if detail == nil {
		alert, err := s.store.GetAlert(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return &alertDetail{}, nil // removed in the meantime
		}
		if err != nil {
			return nil, err
		}
		detail = &alertDetail{programs: models.Activities(alert.OriginalEvents)}
		if len(alert.OriginalEvents) > 0 {
			detail.first = &alert.OriginalEvents[0]
		}
		s.risks.alerts[id] = detail
	}
	detail.used = true
	return detail, nil
}

// programKey holds what decides whether a vulnerability affects a program
func programKey(p *inventory.Process) string {
	key := p.Exe + "\n" + p.Name
	if strings.Contains(p.Cmdline, ".jar") {
		key += "\n" + p.Cmdline
	}
	return key
}

// scan returns what the scan of an image says about programs. It reads the whole
// scan only for programs it was not asked about before.
func (s *search) scan(ctx context.Context, cluster string, summary inventory.Summary, programs []inventory.Process) (*scanDetail, error) {
	key := strings.Join([]string{cluster, summary.Key, summary.Version}, "\n")
	detail := s.risks.scans[key]
	missing := []*inventory.Process{}
	for i := range programs {
		if detail == nil || !hasKey(detail.affected, programKey(&programs[i])) {
			missing = append(missing, &programs[i])
		}
	}
	if detail == nil || len(missing) > 0 {
		image, err := s.store.GetImage(ctx, cluster, summary.Key)
		if err != nil {
			return nil, err
		}
		if image == nil {
			image = &inventory.Image{}
		}
		if detail == nil {
			detail = &scanDetail{summary: summary, affected: map[string][]inventory.Vulnerability{}}
			for _, v := range image.Vulnerabilities {
				detail.ids = append(detail.ids, hash(v.ID))
			}
			s.risks.scans[key] = detail
		}
		for _, program := range missing {
			name := programKey(program)
			if hasKey(detail.affected, name) {
				continue
			}
			detail.affected[name] = nil
			for _, v := range image.Vulnerabilities {
				if v.Affects(program) {
					detail.affected[name] = append(detail.affected[name], v)
				}
			}
		}
	}
	detail.used = true
	return detail, nil
}

func hasKey[V any](m map[string]V, key string) bool {
	_, found := m[key]
	return found
}

func hash(text string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(text)) // never fails
	return h.Sum64()
}

// --- Attacks

// attack is a container or machine with alerts that need someone
type attack struct {
	key string
	// target is nil when it is gone
	target *target
	// alerts has the latest first
	alerts   []*models.Alert
	programs []attackProgram
}

type attackProgram struct {
	models.Activity
	alerts []string
	// cves are the critical and high vulnerabilities, critical counts the former
	cves     []inventory.Vulnerability
	critical int
	parent   int
	depth    int
}

func (s *search) attackRisk(ctx context.Context, a *attack) (*risk, error) {
	worst := a.alerts[0]
	confirmed := 0
	for _, alert := range a.alerts {
		if alertRank[alert.Severity] > alertRank[worst.Severity] {
			worst = alert
		}
		if alert.Status == models.StatusConfirmed {
			confirmed++
		}
	}
	for _, alert := range a.alerts[:min(len(a.alerts), maxTargetAlerts)] {
		if err := s.addPrograms(ctx, a, alert); err != nil {
			return nil, err
		}
	}
	a.linkPrograms()

	r := &risk{ID: riskID(kindAttack, worst.Cluster, a.key), Kind: kindAttack, Severity: worst.Severity, Title: worst.Summary,
		Clusters: []string{worst.Cluster}, LastSeen: &a.alerts[0].LastSeen, cves: map[string]bool{}, workloads: 1,
		meaning: worst.Reasoning, fromAI: worst.Outcome != models.OutcomeUnanalyzed}
	if !r.fromAI {
		r.meaning = "The AI gave no usable answer about this, so the severity comes from Falco. Please judge the events yourself."
	}
	if worst.Recommendation != "" {
		r.advice = append(r.advice, worst.Recommendation)
	}

	switch {
	case confirmed == len(a.alerts):
		r.Reasons = append(r.Reasons, plural(confirmed, "a confirmed threat", "%d confirmed threats"))
	case len(a.alerts) == 1:
		r.Reasons = append(r.Reasons, "an open alert rated "+worst.Severity)
	default:
		r.Reasons = append(r.Reasons, fmt.Sprintf("%d alerts, the worst rated %s", len(a.alerts), worst.Severity))
	}
	vulnerable, gone := []string{}, []string{}
	critical := []inventory.Vulnerability{}
	for i := range a.programs {
		p := &a.programs[i]
		if p.critical > 0 {
			vulnerable = appendNew(vulnerable, programName(&p.Process))
		}
		for _, v := range p.cves {
			r.cves[v.ID] = true
			r.score = max(r.score, v.Score)
			if v.Severity == inventory.Critical {
				critical = append(critical, v)
			}
		}
		if running := a.running(&p.Process); running != nil && running.Deleted {
			gone = appendNew(gone, programName(&p.Process))
		}
	}
	if len(vulnerable) > 0 {
		r.Reasons = append(r.Reasons, "a critical CVE in "+list(vulnerable))
		r.Severity = raise(r.Severity)
		r.advice = append(r.advice, updateAdvice(critical, a.imageName())...)
	}
	if len(gone) > 0 {
		r.Reasons = append(r.Reasons, "the file of "+list(gone)+" is gone or was replaced")
	}
	s.drawAttack(r, a)
	return r, nil
}

// raise returns the next severity
func raise(severity string) string {
	switch severity {
	case "", "Low":
		return "Medium"
	case "Medium":
		return "High"
	default:
		return "Critical"
	}
}

// addPrograms adds the programs of an alert with their vulnerabilities
func (s *search) addPrograms(ctx context.Context, a *attack, alert *models.Alert) error {
	detail, err := s.alertDetail(ctx, alert.ID)
	if err != nil || len(detail.programs) == 0 {
		return err
	}
	affected := func(p *inventory.Process) []inventory.Vulnerability { return nil }
	if alert.Vulnerabilities != nil {
		affected = func(p *inventory.Process) []inventory.Vulnerability {
			return slices.DeleteFunc(slices.Clone(alert.Vulnerabilities.Involved),
				func(v inventory.Vulnerability) bool { return !v.Affects(p) })
		}
	} else if scan, err := s.laterScan(ctx, a.target, alert, detail); err != nil {
		return err
	} else if scan != nil {
		affected = func(p *inventory.Process) []inventory.Vulnerability { return scan.affected[programKey(p)] }
	}

	for _, activity := range detail.programs {
		at := slices.IndexFunc(a.programs, func(p attackProgram) bool {
			return p.Name == activity.Name && p.Exe == activity.Exe && p.Cmdline == activity.Cmdline
		})
		if at < 0 {
			at = len(a.programs)
			p := attackProgram{Activity: activity, parent: -1}
			for _, v := range affected(&activity.Process) {
				if v.Severity == inventory.Critical || v.Severity == inventory.High {
					p.cves = append(p.cves, v)
				}
				if v.Severity == inventory.Critical {
					p.critical++
				}
			}
			a.programs = append(a.programs, p)
		}
		a.programs[at].alerts = append(a.programs[at].alerts, alert.ID)
	}
	return nil
}

// laterScan returns the scan of an alert's image that was made after the alert, or
// nil when there is none
func (s *search) laterScan(ctx context.Context, t *target, alert *models.Alert, detail *alertDetail) (*scanDetail, error) {
	if t == nil || detail.first == nil {
		return nil, nil
	}
	complete := *alert
	complete.OriginalEvents = []models.FalcoEvent{*detail.first}
	for i := range t.containers {
		container := &t.containers[i]
		summary, scanned := t.scans[container.ImageKey]
		if !scanned || !sameImage(&complete, container) {
			continue
		}
		programs := make([]inventory.Process, len(detail.programs))
		for i := range detail.programs {
			programs[i] = detail.programs[i].Process
		}
		return s.scan(ctx, t.Cluster, summary, programs)
	}
	return nil, nil
}

// linkPrograms finds out which of the programs started which
func (a *attack) linkPrograms() {
	for i := range a.programs {
		if len(a.programs[i].Parents) == 0 {
			continue
		}
		for j := range a.programs {
			if a.programs[j].Name == a.programs[i].Parents[0] && !a.startedBy(j, i) {
				a.programs[i].parent = j
				break
			}
		}
	}
	for i := range a.programs {
		for j := a.programs[i].parent; j >= 0; j = a.programs[j].parent {
			a.programs[i].depth++
		}
	}
}

// startedBy reports whether a program is another one or was started by it
func (a *attack) startedBy(program, other int) bool {
	for ; program >= 0; program = a.programs[program].parent {
		if program == other {
			return true
		}
	}
	return false
}

// running returns the process of a program if it still runs
func (a *attack) running(p *inventory.Process) *inventory.Process {
	if a.target == nil {
		return nil
	}
	at := slices.IndexFunc(a.target.processes, func(other inventory.Process) bool {
		return other.Name == p.Name && other.Cmdline == p.Cmdline && (other.Exe == p.Exe || other.Exe == "" || p.Exe == "")
	})
	if at < 0 {
		return nil
	}
	return &a.target.processes[at]
}

func (a *attack) imageName() string {
	if a.target != nil && len(a.target.Images) > 0 {
		return a.target.Images[0]
	}
	return a.alerts[0].Image
}

// --- Exposures

// exposure is a program with critical vulnerabilities and everything that runs it
type exposure struct {
	image, program string
	summary        inventory.Summary
	process        inventory.Process
	root           bool
	// cves are the critical ones
	cves    []inventory.Vulnerability
	targets []*target
}

// findExposures goes through all running programs. It also counts the CVEs. Those
// that are part of an attack are covered.
func (s *search) findExposures(ctx context.Context, covered map[string]bool) ([]*exposure, error) {
	exposures := []*exposure{}
	byProgram := map[[2]string]*exposure{}
	for _, t := range s.targets {
		n := s.found.numbers[t.Cluster]
		if n == nil {
			n = &numbers{images: map[uint64]bool{}, programs: map[uint64]bool{}}
			s.found.numbers[t.Cluster] = n
		}
		imageOf, programsOf := map[string]string{}, map[string][]inventory.Process{}
		keyOf := map[string]string{}
		for _, container := range t.containers {
			imageOf[container.ImageKey] = container.Image
			keyOf[container.ID] = container.ImageKey
		}
		for _, process := range t.processes {
			key := keyOf[process.ContainerID]
			programsOf[key] = append(programsOf[key], process)
		}
		for _, key := range t.imageKeys {
			scan, err := s.scan(ctx, t.Cluster, t.scans[key], programsOf[key])
			if err != nil {
				return nil, err
			}
			for _, id := range scan.ids {
				n.images[id] = true
			}
			for _, process := range programsOf[key] {
				critical := []inventory.Vulnerability{}
				for _, v := range scan.affected[programKey(&process)] {
					n.programs[hash(v.ID)] = true
					if v.Severity == inventory.Critical {
						critical = append(critical, v)
					}
				}
				name := programName(&process)
				if len(critical) == 0 || covered[t.Cluster+"\n"+t.Key+"\n"+name] {
					continue
				}
				id := [2]string{inventory.NormalizeImage(imageOf[key]), name}
				e := byProgram[id]
				if e == nil {
					e = &exposure{image: imageOf[key], program: name, summary: scan.summary, process: process}
					byProgram[id] = e
					exposures = append(exposures, e)
				}
				e.root = e.root || process.UID == 0
				if !slices.Contains(e.targets, t) {
					e.targets = append(e.targets, t)
				}
				for _, v := range critical {
					if !slices.ContainsFunc(e.cves, func(other inventory.Vulnerability) bool { return other.ID == v.ID && other.Package == v.Package }) {
						e.cves = append(e.cves, v)
					}
				}
			}
		}
	}
	return exposures, nil
}

func (s *search) exposureRisk(e *exposure) *risk {
	r := &risk{ID: riskID(kindExposure, inventory.NormalizeImage(e.image), e.program), Kind: kindExposure, Severity: inventory.High,
		cves: map[string]bool{}, workloads: len(e.targets)}
	fixed := 0
	for _, v := range e.cves {
		r.cves[v.ID] = true
		r.score = max(r.score, v.Score)
		if v.Fixed != "" {
			fixed++
		}
	}
	for _, t := range e.targets {
		r.Clusters = appendNew(r.Clusters, t.Cluster)
	}

	cves := plural(len(r.cves), "a critical CVE", "%d critical CVEs")
	if len(e.targets) == 1 {
		r.Title = fmt.Sprintf("%s in %s runs with %s", e.program, e.targets[0].place(), cves)
	} else {
		r.Title = fmt.Sprintf("%s runs with %s in %d workloads", e.program, cves, len(e.targets))
		if len(r.Clusters) > 1 {
			r.Title += fmt.Sprintf(" and %d clusters", len(r.Clusters))
		}
	}
	running := "it is running"
	if e.root {
		running += " as root"
	}
	fix := "no fix yet"
	switch {
	case fixed == len(e.cves):
		fix = "a fix is available"
	case fixed > 0:
		fix = "a fix for some of them"
	}
	r.Reasons = []string{cves + " in " + e.program, running, fix}

	first := e.cves[0]
	r.meaning = fmt.Sprintf("%s is known to have %s", e.program, first.ID)
	if first.Title != "" {
		r.meaning += fmt.Sprintf(" (%s)", first.Title)
	}
	if len(r.cves) > 1 {
		r.meaning += " and " + plural(len(r.cves)-1, "one more critical CVE", "%d more critical CVEs")
	}
	r.meaning += ". No open alert is about it, so it is rated High and not Critical. Whether someone can exploit it depends on who can reach the program."
	if e.summary.EndOfLife {
		r.meaning += fmt.Sprintf(" The image's operating system, %s, gets no more security updates.", e.summary.OS)
	}
	r.advice = updateAdvice(e.cves, e.image)
	if len(e.targets) > 1 && fixed > 0 {
		r.advice = append(r.advice, fmt.Sprintf("Roll the new image out to all %d workloads.", len(e.targets)))
	}
	s.drawExposure(r, e)
	return r
}

// updateAdvice says how to get rid of vulnerabilities
func updateAdvice(cves []inventory.Vulnerability, image string) []string {
	advice, unfixed := []string{}, []string{}
	for _, v := range cves {
		if v.Fixed == "" {
			unfixed = appendNew(unfixed, v.Package)
			continue
		}
		advice = appendNew(advice, fmt.Sprintf("Rebuild %s with %s %s or later.", cmp.Or(image, "the image"), v.Package, v.Fixed))
	}
	advice = advice[:min(len(advice), 3)]
	if len(unfixed) > 0 {
		advice = append(advice, fmt.Sprintf("There is no fix yet for all critical CVEs in %s. Remove it from the image if it is not needed, or limit who can reach it.", list(unfixed)))
	}
	return advice
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return fmt.Sprintf(many, n)
}

// list joins names as in "a, b and c"
func list(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// --- Requests

// in returns the risks of a cluster, or all without one
func (f *findings) in(cluster string) []*risk {
	risks := []*risk{}
	for _, r := range f.risks {
		if cluster == "" || slices.Contains(r.Clusters, cluster) {
			risks = append(risks, r)
		}
	}
	return risks
}

func (c *Console) handleRisks(w http.ResponseWriter, r *http.Request) {
	found, err := c.findRisks(r.Context())
	if err != nil {
		serverError(w, "find risks", err)
		return
	}
	risks := found.in(r.URL.Query().Get("cluster"))
	writeJSON(w, map[string]interface{}{"risks": risks[:min(len(risks), maxRisks)], "total": len(risks),
		"clusters": found.clusters, "blind": found.blind})
}

func (c *Console) handleRisk(w http.ResponseWriter, r *http.Request) {
	found, err := c.findRisks(r.Context())
	if err != nil {
		serverError(w, "find risks", err)
		return
	}
	id := mux.Vars(r)["id"]
	at := slices.IndexFunc(found.risks, func(r *risk) bool { return r.ID == id })
	if at < 0 {
		writeError(w, http.StatusNotFound, "This risk is gone. Its alerts were reviewed, or the program was updated or stopped.")
		return
	}
	match := found.risks[at]
	advice := match.advice
	if advice == nil {
		advice = []string{}
	}
	writeJSON(w, map[string]interface{}{"risk": match, "graph": match.graph, "meaning": match.meaning,
		"advice": advice, "fromAI": match.fromAI, "clusters": found.clusters})
}

func (c *Console) handleMap(w http.ResponseWriter, r *http.Request) {
	found, err := c.findRisks(r.Context())
	if err != nil {
		serverError(w, "find risks", err)
		return
	}
	cluster := r.URL.Query().Get("cluster")
	risks := found.in(cluster)
	shown := risks[:min(len(risks), maxMapRisks)]
	g := newGraph()
	for _, r := range shown {
		g.merge(r.onMap, func(route route) bool { return cluster == "" || route.Nodes[0] == clusterID(cluster) })
	}
	writeJSON(w, map[string]interface{}{"graph": g, "risks": shown, "total": len(risks), "clusters": found.clusters})
}

// day counts the alerts of a day
type day struct {
	Date string `json:"date"`
	Held int    `json:"held"`
	Sent int    `json:"sent"`
}

func (c *Console) handleOverview(w http.ResponseWriter, r *http.Request) {
	found, err := c.findRisks(r.Context())
	if err != nil {
		serverError(w, "find risks", err)
		return
	}
	cluster := r.URL.Query().Get("cluster")
	zone, err := time.LoadLocation(r.URL.Query().Get("zone"))
	if err != nil {
		zone = time.UTC
	}
	risks := found.in(cluster)

	// By date rather than by 24 hours, because of daylight saving time
	now := time.Now().In(zone)
	days := make([]day, chartDays)
	at := map[string]int{}
	for i := range days {
		days[i].Date = time.Date(now.Year(), now.Month(), now.Day()-chartDays+1+i, 12, 0, 0, 0, zone).Format(time.DateOnly)
		at[days[i].Date] = i
	}
	events, alerts, activeAlerts := 0, 0, 0
	for _, a := range found.alerts {
		if cluster != "" && a.cluster != cluster {
			continue
		}
		if now.Sub(a.lastSeen) < 24*time.Hour {
			events += a.events
			alerts++
		}
		if a.active {
			activeAlerts++
		}
		if i, shown := at[a.created.In(zone).Format(time.DateOnly)]; shown {
			if a.forwarded {
				days[i].Sent++
			} else {
				days[i].Held++
			}
		}
	}
	images, programs, linked := map[uint64]bool{}, map[uint64]bool{}, map[string]bool{}
	for name, n := range found.numbers {
		if cluster == "" || name == cluster {
			maps.Copy(images, n.images)
			maps.Copy(programs, n.programs)
		}
	}
	perCluster := map[string]int{}
	for _, r := range found.risks {
		for _, name := range r.Clusters {
			perCluster[name]++
		}
	}
	for _, r := range risks {
		maps.Copy(linked, r.cves)
	}
	writeJSON(w, map[string]interface{}{
		"risks": risks[:min(len(risks), topRisks)], "total": len(risks), "perCluster": perCluster,
		"clusters": found.clusters, "blind": found.blind, "days": days,
		"numbers": map[string]int{"events": events, "alerts": alerts, "activeAlerts": activeAlerts,
			"cves": len(images), "programCves": len(programs), "riskCves": len(linked)},
	})
}
