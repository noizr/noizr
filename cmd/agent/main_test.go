package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"

	"noizr/pkg/fleet"
)

type object = map[string]interface{}

var start = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func falco() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: object{
		"apiVersion": "instance.falcosecurity.dev/v1alpha1", "kind": "Falco",
		"metadata": object{"name": "falco", "namespace": "falco"},
		"status": object{"version": "0.44.1", "resourceType": "DaemonSet", "conditions": []interface{}{
			object{"type": "Available", "status": "True"}}},
	}}
}

func pod(ready bool, terminated object) *unstructured.Unstructured {
	status := object{"name": "falco", "ready": ready, "restartCount": int64(2)}
	if terminated != nil {
		status["lastState"] = object{"terminated": terminated}
		status["state"] = object{"waiting": object{"reason": "CrashLoopBackOff"}}
	}
	return &unstructured.Unstructured{Object: object{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": object{"name": "falco-x", "namespace": "falco", "labels": object{"app.kubernetes.io/name": "falco"}},
		"spec": object{"nodeName": "node-a", "containers": []interface{}{
			object{"name": "falco", "image": "docker.io/falcosecurity/falco:0.44.1"}}},
		"status": object{"containerStatuses": []interface{}{status}},
	}}
}

func setup(t *testing.T, objects ...runtime.Object) (*Agent, *[]*fleet.Report, *fleet.Desired) {
	t.Helper()
	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		falcoResource: "FalcoList", rulesfileResource: "RulesfileList", pluginResource: "PluginList",
		configResource: "ConfigList", podResource: "PodList",
	}, objects...)
	// The fake client does not create what is applied
	client.PrependReactor("patch", "rulesfiles", func(action clienttesting.Action) (bool, runtime.Object, error) {
		patch := action.(clienttesting.PatchAction)
		file := &unstructured.Unstructured{}
		if err := json.Unmarshal(patch.GetPatch(), &file.Object); err != nil {
			return true, nil, err
		}
		tracker, resource := client.Tracker(), action.GetResource()
		_ = tracker.Delete(resource, patch.GetNamespace(), patch.GetName())
		return true, file, tracker.Create(resource, file, patch.GetNamespace())
	})
	var reports []*fleet.Report
	desired := &fleet.Desired{Revision: "r1", Rules: []byte(`[{"rule":"Shell"}]`)}
	clock := start
	return &Agent{
		cluster: &Cluster{client: client},
		now:     func() time.Time { clock = clock.Add(30 * time.Second); return clock },
		send: func(_ context.Context, report *fleet.Report) (*fleet.Desired, error) {
			reports = append(reports, report)
			if desired.Revision == "down" {
				return nil, errors.New("unreachable")
			}
			answer := *desired
			return &answer, nil
		},
	}, &reports, desired
}

func step(t *testing.T, a *Agent) {
	t.Helper()
	if err := a.step(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func written(t *testing.T, a *Agent) *unstructured.Unstructured {
	t.Helper()
	files, err := a.cluster.managedRulesfiles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return files["falco"]
}

func update(t *testing.T, a *Agent, resource schema.GroupVersionResource, item *unstructured.Unstructured) {
	t.Helper()
	_, err := a.cluster.client.Resource(resource).Namespace("falco").Update(context.Background(), item, metav1.UpdateOptions{})
	if err != nil {
		t.Fatal(err)
	}
}

func setInstalled(t *testing.T, a *Agent) {
	t.Helper()
	file := written(t, a)
	file.Object["status"] = object{"conditions": []interface{}{object{"type": "Programmed", "status": "True"}}}
	update(t, a, rulesfileResource, file)
}

func TestReportsAndAppliesExceptions(t *testing.T) {
	a, reports, desired := setup(t, falco(), pod(true, nil))
	step(t, a)
	report := (*reports)[0]
	if !report.OperatorInstalled || len(report.Problems) != 0 || report.Tuning.State != fleet.TuningNone {
		t.Fatalf("unexpected report %+v", report)
	}
	if i := report.Instances[0]; i.Version != "0.44.1" || !i.Available {
		t.Errorf("unexpected instance %+v", i)
	}
	if n := report.Nodes[0]; n.Name != "node-a" || n.Version != "0.44.1" || !n.Ready || n.Restarts != 2 {
		t.Errorf("unexpected node %+v", n)
	}
	file := written(t, a)
	if file == nil || file.GetAnnotations()[revisionAnnotation] != "r1" {
		t.Fatalf("unexpected rules file %+v", file)
	}

	step(t, a)
	if got := (*reports)[1].Tuning; got.State != fleet.TuningPending || got.Revision != "r1" {
		t.Fatalf("tuning %+v, want pending", got)
	}
	setInstalled(t, a)
	step(t, a)
	step(t, a)
	if got := (*reports)[3].Tuning; got.State != fleet.TuningApplied {
		t.Fatalf("tuning %+v, want applied", got)
	}

	desired.Revision = "down"
	if a.step(context.Background()) == nil || written(t, a) == nil {
		t.Fatal("the exceptions must stay while noizr is unreachable")
	}
	desired.Revision, desired.Rules = "", nil
	step(t, a)
	if written(t, a) != nil {
		t.Fatal("the exceptions were not removed")
	}
}

func TestTakesBackExceptionsThatBreakFalco(t *testing.T) {
	a, reports, desired := setup(t, falco(), pod(true, nil))
	step(t, a)
	crash := func(exitCode int64, at time.Time) *unstructured.Unstructured {
		return pod(false, object{"exitCode": exitCode, "finishedAt": at.Format(time.RFC3339)})
	}

	for _, unrelated := range []*unstructured.Unstructured{crash(1, start.Add(-time.Hour)), crash(137, start.Add(time.Hour))} {
		update(t, a, podResource, unrelated)
		step(t, a)
		if written(t, a) == nil {
			t.Fatal("an unrelated stop was blamed on the exceptions")
		}
	}

	update(t, a, podResource, crash(1, start.Add(time.Hour)))
	step(t, a)
	got := (*reports)[3].Tuning
	if got.State != fleet.TuningRolledBack || got.Revision != "r1" || !strings.Contains(got.Message, "node-a") {
		t.Fatalf("tuning %+v, want rolled back", got)
	}
	if written(t, a) != nil {
		t.Fatal("the exceptions were not removed, or came back")
	}

	desired.Revision = "r2"
	step(t, a)
	if written(t, a) != nil {
		t.Fatal("exceptions were applied while Falco was still down")
	}
	update(t, a, podResource, pod(true, nil))
	step(t, a)
	if file := written(t, a); file == nil || file.GetAnnotations()[revisionAnnotation] != "r2" {
		t.Fatalf("unexpected rules file %+v", file)
	}
}
