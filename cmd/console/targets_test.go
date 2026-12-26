package main

import (
	"context"
	"testing"
	"time"

	"noizr/pkg/inventory"
	"noizr/pkg/models"
	"noizr/pkg/store"
)

// addRuntime stores two replicas of a scanned container, one that was not scanned
// and the processes of their machine
func (c *client) addRuntime() {
	c.t.Helper()
	ctx, s := context.Background(), c.console.store
	if _, err := s.AddCluster(ctx, "prod"); err != nil {
		c.t.Fatal(err)
	}
	web := inventory.Container{ID: "aaaaaaaaaaaa1", Name: "nginx", Namespace: "shop", Pod: "web-1", Node: "node-a",
		OwnerKind: "Deployment", OwnerName: "web", Image: "nginx:1.25", ImageKey: "k"}
	second := web
	second.ID, second.Pod = "bbbbbbbbbbbb1", "web-2"
	db := inventory.Container{ID: "cccccccccccc1", Name: "db", Namespace: "shop", Pod: "db-0", Node: "node-a", OwnerKind: "StatefulSet", OwnerName: "db"}
	missing, err := s.SaveContainers(ctx, "prod", &inventory.Containers{Containers: []inventory.Container{db, web, second},
		Nodes: []string{"node-a"}, Images: []inventory.ImageVersion{{Key: "k", Version: "1"}}})
	if err != nil || len(missing) != 1 {
		c.t.Fatalf("missing %v, err %v", missing, err)
	}
	image := &inventory.Image{Summary: inventory.Summary{Key: "k", Version: "1"}, Vulnerabilities: []inventory.Vulnerability{
		{ID: "CVE-2026-1", Severity: "Critical", Package: "zlib", System: true},
		{ID: "CVE-2026-2", Severity: "High", Package: "bash", System: true}}}
	image.Normalize()
	if err := s.SaveImage(ctx, "prod", image); err != nil {
		c.t.Fatal(err)
	}
	err = s.SaveProcesses(ctx, "prod", &inventory.Processes{Node: "node-a", ReportedAt: time.Now(), Processes: []inventory.Process{
		{Name: "sshd", Exe: "/usr/sbin/sshd", Count: 1},
		{ContainerID: web.ID, Name: "nginx", Exe: "/usr/sbin/nginx", Cmdline: "nginx", Count: 2},
		{ContainerID: second.ID, Name: "nginx", Exe: "/usr/sbin/nginx", Cmdline: "nginx", Count: 3}}})
	if err != nil {
		c.t.Fatal(err)
	}
}

// addShellAlert stores an alert about a shell in the scanned container, as it was
// before noizr knew the container
func (c *client) addShellAlert() {
	c.t.Helper()
	event := models.FalcoEvent{Rule: "Shell", Cluster: "prod", OutputFields: map[string]interface{}{
		"container.id": "aaaaaaaaaaaa", "container.name": "nginx", "proc.name": "bash", "proc.exepath": "/bin/bash", "user.name": "root"}}
	err := c.console.store.SaveResult(context.Background(), store.Result{Alert: models.EnrichedEvent{
		ID: "shell", Outcome: models.OutcomeThreat, Severity: "High", Cluster: "prod", Workload: "prod/container:aaaaaaaaaaaa",
		Container: "nginx", EventCount: 1, CreatedAt: time.Now(), OriginalEvents: []models.FalcoEvent{event}}})
	if err != nil {
		c.t.Fatal(err)
	}
}

type dict = map[string]interface{}

func names(answer dict) []string {
	var list []string
	for _, t := range answer["targets"].([]interface{}) {
		list = append(list, t.(dict)["name"].(string))
	}
	return list
}

func TestRuntimeList(t *testing.T) {
	c := signedIn(t)
	c.addRuntime()
	c.addShellAlert()

	answer := c.call("GET", "/targets", "", 200)
	if got := names(answer); len(got) != 3 || got[0] != "nginx" {
		t.Fatalf("targets %v, want the one with an alert first", got)
	}
	if answer["containers"] != 3.0 || answer["scanned"] != 2.0 {
		t.Errorf("containers %v, scanned %v", answer["containers"], answer["scanned"])
	}
	first := answer["targets"].([]interface{})[0].(dict)
	if first["replicas"] != 2.0 || first["openAlerts"] != 1.0 || first["severity"] != "High" {
		t.Errorf("unexpected target %v", first)
	}

	for query, want := range map[string]string{
		"show=both": "nginx", "show=machines": "node-a", "q=cve-2026-2": "nginx", "q=sshd": "node-a", "q=db-0": "db",
		"q=CVE-2020-1": "", "cluster=other": "",
	} {
		got := names(c.call("GET", "/targets?"+query, "", 200))
		if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || got[0] != want) {
			t.Errorf("%s: %v, want %q", query, got, want)
		}
	}
}

func TestRuntimeDetail(t *testing.T) {
	c := signedIn(t)
	c.addRuntime()
	c.addShellAlert()

	answer := c.call("GET", "/target?cluster=prod&key=shop/Deployment/web/nginx", "", 200)
	processes := answer["processes"].([]interface{})
	shell, nginx := processes[0].(dict), processes[1].(dict)
	if len(processes) != 2 || shell["name"] != "bash" || shell["running"] != false || shell["counts"].(dict)["high"] != 1.0 {
		t.Errorf("unexpected processes %v", processes)
	}
	if nginx["running"] != true || nginx["count"] != 5.0 {
		t.Errorf("unexpected process %v", nginx)
	}
	flaws := answer["images"].([]interface{})[0].(dict)["vulnerabilities"].([]interface{})
	if used := flaws[1].(dict)["usedBy"]; len(flaws) != 2 || flaws[0].(dict)["usedBy"] != nil || used.([]interface{})[0] != "bash" {
		t.Errorf("unexpected vulnerabilities %v", flaws)
	}
	c.call("GET", "/target?cluster=prod&key=machine/node-a", "", 200)
	c.call("GET", "/target?cluster=prod&key=gone", "", 404)
}

func TestAlertGetsScanThatCameLater(t *testing.T) {
	c := signedIn(t)
	c.addShellAlert()
	if answer := c.call("GET", "/alerts/shell", "", 200); answer["running"] != false || answer["alert"].(dict)["vulnerabilities"] != nil {
		t.Fatalf("unexpected answer %v", answer)
	}
	c.addRuntime()
	answer := c.call("GET", "/alerts/shell", "", 200)
	found, _ := answer["alert"].(dict)["vulnerabilities"].(dict)
	if answer["running"] != true || found == nil || len(found["involved"].([]interface{})) != 1 {
		t.Fatalf("unexpected answer %v", answer)
	}
	if processes := answer["processes"].([]interface{}); len(processes) != 1 || processes[0].(dict)["user"] != "root" {
		t.Errorf("unexpected processes %v", processes)
	}
}
