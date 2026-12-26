package main

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"noizr/pkg/inventory"
	"noizr/pkg/models"
	"noizr/pkg/store"
)

// addWeb stores a cluster where two pods run nginx, whose scan has a critical and a
// high vulnerability in nginx and a critical one in a program that does not run
func (c *client) addWeb(cluster string) {
	c.t.Helper()
	ctx, s := context.Background(), c.console.store
	if _, err := s.AddCluster(ctx, cluster); err != nil {
		c.t.Fatal(err)
	}
	containers, processes := []inventory.Container{}, []inventory.Process{}
	for i := 0; i < 2; i++ {
		id := fmt.Sprintf("web%d%010d", i, 0)
		containers = append(containers, inventory.Container{ID: id, Name: "nginx", Namespace: "shop", Pod: fmt.Sprint("web-", i), Node: "node",
			OwnerKind: "Deployment", OwnerName: "web", Image: "nginx:1.25", ImageKey: "k"})
		processes = append(processes, inventory.Process{ContainerID: id, Name: "nginx", Exe: "/usr/sbin/nginx", Cmdline: "nginx", Count: 1})
	}
	if _, err := s.SaveContainers(ctx, cluster, &inventory.Containers{Containers: containers, Nodes: []string{"node"},
		Images: []inventory.ImageVersion{{Key: "k", Version: "1"}}}); err != nil {
		c.t.Fatal(err)
	}
	image := &inventory.Image{Summary: inventory.Summary{Key: "k", Version: "1"}, Vulnerabilities: []inventory.Vulnerability{
		{ID: "CVE-2026-1", Severity: "Critical", Score: 9.8, Package: "nginx", Installed: "1.25", Fixed: "1.26", System: true},
		{ID: "CVE-2026-2", Severity: "High", Package: "nginx", System: true},
		{ID: "CVE-2026-3", Severity: "Critical", Package: "perl", System: true}}}
	image.Normalize()
	if err := s.SaveImage(ctx, cluster, image); err != nil {
		c.t.Fatal(err)
	}
	if err := s.SaveProcesses(ctx, cluster, &inventory.Processes{Node: "node", ReportedAt: time.Now(), Processes: processes}); err != nil {
		c.t.Fatal(err)
	}
	c.console.risks.forget()
}

// addWebAlert stores an alert about a process in the web container
func (c *client) addWebAlert(id, cluster, outcome, severity, process string) {
	c.t.Helper()
	event := models.FalcoEvent{Rule: "Rule " + id, Cluster: cluster, OutputFields: map[string]interface{}{
		"container.id": "web000000000", "container.name": "nginx", "k8s.ns.name": "shop", "k8s.pod.name": "web-0",
		"proc.name": process, "proc.exepath": "/usr/sbin/" + process, "proc.cmdline": process, "user.name": "root"}}
	err := c.console.store.SaveResult(context.Background(), store.Result{Alert: models.EnrichedEvent{
		ID: id, Outcome: outcome, Severity: severity, Summary: "about " + id, Recommendation: "check " + id, Cluster: cluster,
		Target: "shop/Deployment/web/nginx", Container: "nginx", Namespace: "shop", EventCount: 5, CreatedAt: time.Now(),
		OriginalEvents: []models.FalcoEvent{event}}})
	if err != nil {
		c.t.Fatal(err)
	}
	c.console.risks.forget()
}

// risks lists what the console says about the risks, as "severity title"
func (c *client) risks(cluster string) (list []string, ids []string) {
	c.t.Helper()
	for _, r := range c.call("GET", "/risks?cluster="+cluster, "", 200)["risks"].([]interface{}) {
		list = append(list, fmt.Sprint(r.(dict)["severity"], " ", r.(dict)["title"]))
		ids = append(ids, r.(dict)["id"].(string))
	}
	return list, ids
}

func (c *client) wantRisks(cluster string, want ...string) []string {
	c.t.Helper()
	got, ids := c.risks(cluster)
	if !slices.Equal(got, want) {
		c.t.Fatalf("risks of %q: %q, want %q", cluster, got, want)
	}
	return ids
}

func TestNoRisks(t *testing.T) {
	c := signedIn(t)
	c.wantRisks("")
	c.call("GET", "/overview?zone=Nowhere/Land", "", 200)
	if nodes := c.call("GET", "/map", "", 200)["graph"].(dict)["nodes"]; nodes == nil {
		t.Error("the map has no list of nodes")
	}
	c.call("GET", "/risks/x", "", 404)
}

func TestExposureIsOneRiskAcrossClusters(t *testing.T) {
	c := signedIn(t)
	c.addWeb("prod")
	c.wantRisks("", "High nginx in shop/web runs with a critical CVE")
	c.addWeb("test")
	id := c.wantRisks("", "High nginx runs with a critical CVE in 2 workloads and 2 clusters")[0]
	c.wantRisks("test", "High nginx runs with a critical CVE in 2 workloads and 2 clusters")
	c.wantRisks("other")

	answer := c.call("GET", "/risks/"+id, "", 200)
	if advice := fmt.Sprint(answer["advice"]); !strings.Contains(advice, "nginx 1.26 or later") || answer["fromAI"] != false {
		t.Errorf("unexpected answer %v", answer)
	}
	checkGraph(t, answer["graph"].(dict))
}

func TestCriticalCVERaisesAttack(t *testing.T) {
	c := signedIn(t)
	c.addWeb("prod")
	c.addWeb("test")
	c.addWebAlert("shell", "prod", models.OutcomeThreat, "Medium", "sh")
	const exposure = "High nginx runs with a critical CVE in 2 workloads and 2 clusters"
	c.wantRisks("", exposure, "Medium about shell")

	// Now the vulnerable program itself is part of the attack, in one of the clusters
	c.addWebAlert("nginx", "prod", models.OutcomeThreat, "High", "nginx")
	c.addWebAlert("cron", "prod", models.OutcomeBenign, "Critical", "cron")
	ids := c.wantRisks("", "Critical about nginx", "High nginx in shop/web runs with a critical CVE")
	c.wantRisks("test", "High nginx in shop/web runs with a critical CVE")
	answer := c.call("GET", "/risks/"+ids[0], "", 200)
	reasons := fmt.Sprint(answer["risk"].(dict)["reasons"])
	if !strings.Contains(reasons, "2 alerts, the worst rated High") || !strings.Contains(reasons, "a critical CVE in nginx") {
		t.Errorf("reasons %s", reasons)
	}
	checkGraph(t, answer["graph"].(dict))
}

func TestReviewedAlertsEndARisk(t *testing.T) {
	c := signedIn(t)
	if _, err := c.console.store.AddCluster(context.Background(), "prod"); err != nil {
		t.Fatal(err)
	}
	// noizr does not know the container, as if it were gone
	c.addWebAlert("shell", "prod", models.OutcomeThreat, "High", "sh")
	id := c.wantRisks("", "High about shell")[0]
	checkGraph(t, c.call("GET", "/risks/"+id, "", 200)["graph"].(dict))

	c.call("POST", "/alerts/shell/status", `{"status":"confirmed"}`, 200)
	c.wantRisks("", "High about shell")
	c.call("POST", "/alerts/shell/status", `{"status":"resolved"}`, 200)
	c.wantRisks("")
	c.call("GET", "/risks/"+id, "", 404)
}

func TestMapOfOneCluster(t *testing.T) {
	c := signedIn(t)
	c.addWeb("prod")
	c.addWeb("test")
	clusters := func(query string) (names []string) {
		g := c.call("GET", "/map"+query, "", 200)["graph"].(dict)
		checkGraph(t, g)
		for _, n := range g["nodes"].([]interface{}) {
			if n.(dict)["kind"] == nodeCluster {
				names = append(names, n.(dict)["title"].(string))
			}
		}
		slices.Sort(names)
		return names
	}
	if got := clusters(""); !slices.Equal(got, []string{"prod", "test"}) {
		t.Errorf("clusters %v", got)
	}
	if got := clusters("?cluster=test"); !slices.Equal(got, []string{"test"}) {
		t.Errorf("clusters %v", got)
	}
}

func TestOverview(t *testing.T) {
	c := signedIn(t)
	c.addWeb("prod")
	c.addWeb("test")
	c.addWebAlert("shell", "prod", models.OutcomeThreat, "High", "sh")
	c.addWebAlert("cron", "prod", models.OutcomeBenign, "", "cron")

	for cluster, want := range map[string]string{
		"":     "map[activeAlerts:1 alerts:2 cves:3 events:10 programCves:2 riskCves:1]",
		"test": "map[activeAlerts:0 alerts:0 cves:3 events:0 programCves:2 riskCves:1]",
	} {
		answer := c.call("GET", "/overview?zone=Europe/Berlin&cluster="+cluster, "", 200)
		if got := fmt.Sprint(answer["numbers"]); got != want {
			t.Errorf("%q: numbers %s, want %s", cluster, got, want)
		}
		days := answer["days"].([]interface{})
		today := days[len(days)-1].(dict)
		if held := map[string]float64{"": 1}[cluster]; len(days) != chartDays || today["held"] != held || today["sent"] != held {
			t.Errorf("%q: days %v", cluster, days)
		}
	}
}

// checkGraph makes sure that every way leads through known nodes, from left to right
func checkGraph(t *testing.T, g dict) {
	t.Helper()
	columns := map[string]float64{}
	for _, n := range g["nodes"].([]interface{}) {
		columns[n.(dict)["id"].(string)] = n.(dict)["column"].(float64)
	}
	routes := g["routes"].([]interface{})
	if len(columns) == 0 || len(routes) == 0 {
		t.Fatalf("empty graph %v", g)
	}
	for _, r := range routes {
		last := -1.0
		for _, id := range r.(dict)["nodes"].([]interface{}) {
			column, known := columns[id.(string)]
			if !known || column <= last {
				t.Errorf("node %q is unknown or not right of the one before in %v", id, r)
			}
			last = column
		}
	}
}
