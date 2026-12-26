// Package ocsf writes alerts in the Open Cybersecurity Schema Framework, which
// many security tools and data lakes can read: https://schema.ocsf.io
package ocsf

import (
	"path"
	"strings"
	"time"

	"noizr/pkg/inventory"
	"noizr/pkg/models"
	"noizr/pkg/version"
)

// SchemaVersion is the version of OCSF that the findings follow
const SchemaVersion = "1.8.0"

// Numbers the schema assigns
const (
	findingsCategory = 2
	detectionFinding = 2004
	activityCreate   = 1
	statusNew        = 1
	analyticRule     = 1
	fileRegular      = 1
)

var severityIDs = map[string]int{"Low": 2, "Medium": 3, "High": 4, "Critical": 5}

type object = map[string]interface{}

// Finding returns an alert as a Detection Finding. Its evidences are the processes
// with their container, its vulnerabilities those of the image.
func Finding(alert *models.EnrichedEvent) object {
	finding := object{
		"category_uid": findingsCategory, "category_name": "Findings",
		"class_uid": detectionFinding, "class_name": "Detection Finding",
		"activity_id": activityCreate, "activity_name": "Create",
		"type_uid": detectionFinding*100 + activityCreate, "type_name": "Detection Finding: Create",
		"time":        alert.CreatedAt.UnixMilli(),
		"severity_id": severityIDs[alert.Severity], "severity": orUnknown(alert.Severity),
		"status_id": statusNew, "status": "New",
		"message":  alert.Summary,
		"count":    alert.EventCount,
		"is_alert": true,
		"metadata": object{
			"version": SchemaVersion, "uid": alert.ID, "log_name": "noizr",
			"product": object{"name": "noizr", "vendor_name": "noizr", "version": version.Version},
		},
		"finding_info": findingInfo(alert),
		"evidences":    evidences(alert),
	}
	if alert.Outcome != models.OutcomeUnanalyzed {
		finding["confidence_score"] = int(alert.ConfidenceScore*100 + 0.5)
		finding["confidence_id"], finding["confidence"] = confidence(alert.ConfidenceScore)
	}
	if alert.Recommendation != "" {
		finding["remediation"] = object{"desc": alert.Recommendation}
	}
	if alert.Vulnerabilities != nil {
		if list := vulnerabilities(alert.Vulnerabilities); len(list) > 0 {
			finding["vulnerabilities"] = list
		}
	}
	if resource := resource(alert); resource != nil {
		finding["resources"] = []object{resource}
	}
	return finding
}

func orUnknown(severity string) string {
	if severity == "" {
		return "Unknown"
	}
	return severity
}

func confidence(score float64) (int, string) {
	switch {
	case score >= 0.8:
		return 3, "High"
	case score >= 0.5:
		return 2, "Medium"
	default:
		return 1, "Low"
	}
}

func findingInfo(alert *models.EnrichedEvent) object {
	info := object{"uid": alert.ID, "title": alert.Summary, "created_time": alert.CreatedAt.UnixMilli(),
		"data_sources": []string{"Falco"}, "types": alert.Rules}
	set(info, "desc", alert.Reasoning)
	if len(alert.Rules) > 0 {
		info["analytic"] = object{"type_id": analyticRule, "type": "Rule", "name": alert.Rules[0]}
	}
	for i := range alert.OriginalEvents {
		event := &alert.OriginalEvents[i]
		last := event.LastTime
		if last == "" {
			last = event.Time
		}
		if t, err := time.Parse(time.RFC3339Nano, event.Time); err == nil {
			if first, found := info["first_seen_time"].(int64); !found || t.UnixMilli() < first {
				info["first_seen_time"] = t.UnixMilli()
			}
		}
		if t, err := time.Parse(time.RFC3339Nano, last); err == nil {
			if latest, found := info["last_seen_time"].(int64); !found || t.UnixMilli() > latest {
				info["last_seen_time"] = t.UnixMilli()
			}
		}
	}
	return info
}

func evidences(alert *models.EnrichedEvent) []object {
	container := container(alert)
	list := []object{}
	for _, activity := range models.Activities(alert.OriginalEvents) {
		process := object{"name": activity.Name}
		set(process, "cmd_line", activity.Cmdline)
		if activity.Exe != "" {
			process["file"] = object{"name": path.Base(activity.Exe), "path": activity.Exe, "type_id": fileRegular}
		}
		if activity.User != "" {
			process["user"] = object{"name": activity.User}
		}
		child := process
		for _, name := range activity.Parents {
			parent := object{"name": name}
			child["parent_process"] = parent
			child = parent
		}
		evidence := object{"process": process, "data": object{"rules": activity.Rules, "files": activity.Files}}
		if container != nil {
			evidence["container"] = container
		}
		list = append(list, evidence)
	}
	if len(list) == 0 && container != nil {
		list = append(list, object{"container": container})
	}
	return list
}

func container(alert *models.EnrichedEvent) object {
	if len(alert.OriginalEvents) == 0 || alert.OriginalEvents[0].OnMachine() {
		return nil
	}
	place := alert.OriginalEvents[0].Place()
	if place.ContainerID == "" && alert.Container == "" {
		return nil
	}
	result := object{}
	set(result, "uid", place.ContainerID)
	set(result, "name", alert.Container)
	if alert.Pod != "" {
		result["orchestrator"] = "Kubernetes"
	}
	if alert.Image != "" {
		image := object{"uid": alert.Image, "name": alert.Image}
		set(image, "tag", place.Tag)
		result["image"] = image
	}
	return result
}

// resource is what the alert is about: a pod or a machine
func resource(alert *models.EnrichedEvent) object {
	result := object{}
	set(result, "uid", alert.Target)
	set(result, "namespace", alert.Namespace)
	if len(alert.Nodes) > 0 {
		result["hostname"] = alert.Nodes[0]
	}
	if alert.Pod != "" {
		result["name"], result["type"] = alert.Pod, "Pod"
	} else if len(alert.OriginalEvents) > 0 && alert.OriginalEvents[0].OnMachine() && len(alert.Nodes) > 0 {
		result["name"], result["type"] = alert.Nodes[0], "Node"
	}
	if alert.Cluster != "" {
		result["group"] = object{"name": alert.Cluster, "type": "Cluster"}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func vulnerabilities(findings *inventory.Findings) []object {
	list := []object{}
	for _, group := range [][]inventory.Vulnerability{findings.Involved, findings.Others} {
		for _, v := range group {
			affected := object{"name": v.Package, "version": v.Installed}
			set(affected, "fixed_in_version", v.Fixed)
			set(affected, "path", v.Path)
			item := object{"severity": v.Severity, "is_fix_available": v.Fixed != "", "affected_packages": []object{affected}}
			set(item, "title", v.Title)
			// The scanner also reports flaws that have no CVE number
			kind := "advisory"
			if strings.HasPrefix(v.ID, "CVE-") {
				kind = "cve"
			}
			item[kind] = object{"uid": v.ID}
			if v.Link != "" {
				item["references"] = []string{v.Link}
			}
			list = append(list, item)
		}
	}
	return list
}

func set(o object, name, value string) {
	if value != "" {
		o[name] = value
	}
}
