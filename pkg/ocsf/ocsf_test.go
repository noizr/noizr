package ocsf

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"noizr/pkg/inventory"
	"noizr/pkg/models"
)

func TestFinding(t *testing.T) {
	alert := &models.EnrichedEvent{
		ID: "a1", Summary: "Shell", Severity: "High", ConfidenceScore: 0.9, Outcome: models.OutcomeThreat,
		CreatedAt: time.UnixMilli(5000), Cluster: "prod", Pod: "web-1", Container: "nginx", Image: "nginx", Rules: []string{"Shell"},
		OriginalEvents: []models.FalcoEvent{{Rule: "Shell", Time: "1970-01-01T00:00:01Z", LastTime: "1970-01-01T00:00:03Z",
			OutputFields: map[string]interface{}{"container.id": "c1", "container.image.tag": "1.25", "proc.name": "bash",
				"proc.exepath": "/bin/bash", "proc.pname": "sh", "proc.aname[2]": "nginx"}}},
		Vulnerabilities: &inventory.Findings{
			Involved: []inventory.Vulnerability{{ID: "CVE-2026-1", Package: "bash", Installed: "5.1", Fixed: "5.2"}},
			Others:   []inventory.Vulnerability{{ID: "GHSA-x", Package: "lib"}}},
	}
	data, err := json.Marshal(Finding(alert))
	if err != nil {
		t.Fatal(err)
	}
	var finding map[string]interface{}
	if err := json.Unmarshal(data, &finding); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		path []interface{}
		want interface{}
	}{
		{[]interface{}{"type_uid"}, 200401.0},
		{[]interface{}{"severity_id"}, 4.0},
		{[]interface{}{"time"}, 5000.0},
		{[]interface{}{"confidence_score"}, 90.0},
		{[]interface{}{"finding_info", "first_seen_time"}, 1000.0},
		{[]interface{}{"finding_info", "last_seen_time"}, 3000.0},
		{[]interface{}{"evidences", 0, "container", "image", "tag"}, "1.25"},
		{[]interface{}{"evidences", 0, "process", "parent_process", "parent_process", "name"}, "nginx"},
		{[]interface{}{"vulnerabilities", 0, "cve", "uid"}, "CVE-2026-1"},
		{[]interface{}{"vulnerabilities", 0, "affected_packages", 0, "fixed_in_version"}, "5.2"},
		{[]interface{}{"vulnerabilities", 1, "advisory", "uid"}, "GHSA-x"},
		{[]interface{}{"resources", 0, "group", "name"}, "prod"},
	} {
		var value interface{} = finding
		for _, step := range tt.path {
			switch step := step.(type) {
			case string:
				value = value.(map[string]interface{})[step]
			case int:
				value = value.([]interface{})[step]
			}
		}
		if !reflect.DeepEqual(value, tt.want) {
			t.Errorf("%v = %v, want %v", tt.path, value, tt.want)
		}
	}
}
