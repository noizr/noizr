package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"noizr/pkg/fleet"
)

// The resources of the Falco operator, github.com/falcosecurity/falco-operator
var (
	falcoResource     = schema.GroupVersionResource{Group: "instance.falcosecurity.dev", Version: "v1alpha1", Resource: "falcos"}
	rulesfileResource = artifactResource("rulesfiles")
	pluginResource    = artifactResource("plugins")
	configResource    = artifactResource("configs")
	podResource       = schema.GroupVersionResource{Version: "v1", Resource: "pods"}
)

func artifactResource(name string) schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: "artifact.falcosecurity.dev", Version: "v1alpha1", Resource: name}
}

const (
	// rulesfileName is the only resource the agent ever writes
	rulesfileName = fleet.RulesfileName
	// rulesPriority loads the exceptions after the rules they refer to
	rulesPriority = 99
	fieldManager  = "noizr-agent"

	managedByLabel     = "app.kubernetes.io/managed-by"
	managedBy          = "noizr"
	revisionAnnotation = "noizr.io/revision"
	appliedAnnotation  = "noizr.io/applied-at"

	falcoPodSelector = "app.kubernetes.io/name=falco"
	falcoContainer   = "falco"
)

// Cluster reads and changes the Falco installation of a Kubernetes cluster
type Cluster struct {
	client dynamic.Interface
}

// inspect describes the Falco installation, all but its tuning
func (c *Cluster) inspect(ctx context.Context) *fleet.Report {
	report := &fleet.Report{Instances: []fleet.Instance{}, Nodes: []fleet.Node{}, Artifacts: []fleet.Artifact{}}
	problem := func(what string, err error) {
		report.Problems = append(report.Problems, fmt.Sprintf("Cannot list %s: %v", what, err))
	}

	pods, err := c.falcoPods(ctx)
	if err != nil {
		problem("Falco pods", err)
	}
	for i := range pods {
		report.Nodes = append(report.Nodes, describePod(&pods[i]))
	}

	instances, err := c.list(ctx, falcoResource, metav1.ListOptions{})
	if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
		return report // the operator is not installed
	}
	report.OperatorInstalled = true
	if err != nil {
		problem("Falco instances", err)
	}
	for i := range instances {
		report.Instances = append(report.Instances, describeInstance(&instances[i]))
	}
	for _, resource := range []schema.GroupVersionResource{rulesfileResource, pluginResource, configResource} {
		artifacts, err := c.list(ctx, resource, metav1.ListOptions{})
		if err != nil {
			problem(resource.Resource, err)
		}
		for i := range artifacts {
			report.Artifacts = append(report.Artifacts, describeArtifact(&artifacts[i]))
		}
	}
	return report
}

func (c *Cluster) list(ctx context.Context, resource schema.GroupVersionResource, options metav1.ListOptions) ([]unstructured.Unstructured, error) {
	list, err := c.client.Resource(resource).List(ctx, options)
	if err != nil {
		return nil, err
	}
	return list.Items, nil
}

func (c *Cluster) falcoPods(ctx context.Context) ([]corev1.Pod, error) {
	items, err := c.list(ctx, podResource, metav1.ListOptions{LabelSelector: falcoPodSelector})
	if err != nil {
		return nil, err
	}
	pods := make([]corev1.Pod, 0, len(items))
	for _, item := range items {
		var pod corev1.Pod
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &pod); err != nil {
			return nil, err
		}
		if containerOf(&pod) != nil && pod.DeletionTimestamp == nil {
			pods = append(pods, pod)
		}
	}
	return pods, nil
}

func containerOf(pod *corev1.Pod) *corev1.Container {
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == falcoContainer {
			return &pod.Spec.Containers[i]
		}
	}
	return nil
}

func statusOf(pod *corev1.Pod) *corev1.ContainerStatus {
	for i := range pod.Status.ContainerStatuses {
		if pod.Status.ContainerStatuses[i].Name == falcoContainer {
			return &pod.Status.ContainerStatuses[i]
		}
	}
	return nil
}

func describePod(pod *corev1.Pod) fleet.Node {
	node := fleet.Node{Name: pod.Spec.NodeName, Namespace: pod.Namespace, Pod: pod.Name}
	image, _, _ := strings.Cut(containerOf(pod).Image, "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		node.Version = image[i+1:]
	}
	status := statusOf(pod)
	if status == nil {
		node.Message = string(pod.Status.Phase)
		return node
	}
	node.Ready = status.Ready
	node.Restarts = int64(status.RestartCount)
	if waiting := status.State.Waiting; waiting != nil {
		node.Message = waiting.Reason
	}
	return node
}

func describeInstance(item *unstructured.Unstructured) fleet.Instance {
	instance := fleet.Instance{Namespace: item.GetNamespace(), Name: item.GetName()}
	instance.Type, _, _ = unstructured.NestedString(item.Object, "status", "resourceType")
	instance.Version, _, _ = unstructured.NestedString(item.Object, "status", "version")
	available := condition(item, "Available")
	instance.Available = available.Status == metav1.ConditionTrue
	if reconciled := condition(item, "Reconciled"); reconciled.Status == metav1.ConditionFalse {
		instance.Message = reconciled.Message
	} else if !instance.Available {
		instance.Message = available.Message
	}
	return instance
}

func describeArtifact(item *unstructured.Unstructured) fleet.Artifact {
	artifact := fleet.Artifact{
		Kind:      item.GetKind(),
		Namespace: item.GetNamespace(),
		Name:      item.GetName(),
		Managed:   item.GetLabels()[managedByLabel] == managedBy,
		Installed: string(metav1.ConditionUnknown),
	}
	artifact.Priority, _, _ = unstructured.NestedInt64(item.Object, "spec", "priority")

	var sources []string
	if repository, found, _ := unstructured.NestedString(item.Object, "spec", "ociArtifact", "image", "repository"); found {
		if tag, _, _ := unstructured.NestedString(item.Object, "spec", "ociArtifact", "image", "tag"); tag != "" {
			repository += ":" + tag
		}
		sources = append(sources, repository)
	}
	if name, found, _ := unstructured.NestedString(item.Object, "spec", "configMapRef", "name"); found {
		sources = append(sources, "ConfigMap "+name)
	}
	spec, _, _ := unstructured.NestedMap(item.Object, "spec")
	if spec["inlineRules"] != nil || (item.GetKind() == "Config" && spec["config"] != nil) {
		sources = append(sources, "inline")
	}
	artifact.Source = strings.Join(sources, ", ")

	if programmed := installed(item); programmed.Status != "" {
		artifact.Installed = string(programmed.Status)
		if programmed.Status != metav1.ConditionTrue {
			artifact.Message = programmed.Message
		}
	}
	return artifact
}

// installed returns the condition that says whether the current version of an
// artifact is on the nodes
func installed(item *unstructured.Unstructured) metav1.Condition {
	programmed := condition(item, "Programmed")
	if programmed.ObservedGeneration != 0 && programmed.ObservedGeneration != item.GetGeneration() {
		return metav1.Condition{Status: metav1.ConditionUnknown, Message: "Waiting for the operator"}
	}
	return programmed
}

func condition(item *unstructured.Unstructured, name string) metav1.Condition {
	var status struct {
		Conditions []metav1.Condition `json:"conditions"`
	}
	if object, found, _ := unstructured.NestedMap(item.Object, "status"); found {
		_ = runtime.DefaultUnstructuredConverter.FromUnstructured(object, &status)
	}
	if found := meta.FindStatusCondition(status.Conditions, name); found != nil {
		return *found
	}
	return metav1.Condition{}
}

// managedRulesfiles returns the rules files noizr wrote, by namespace
func (c *Cluster) managedRulesfiles(ctx context.Context) (map[string]*unstructured.Unstructured, error) {
	items, err := c.list(ctx, rulesfileResource, metav1.ListOptions{LabelSelector: managedByLabel + "=" + managedBy})
	if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	files := map[string]*unstructured.Unstructured{}
	for i := range items {
		if items[i].GetName() == rulesfileName {
			files[items[i].GetNamespace()] = &items[i]
		}
	}
	return files, nil
}

// apply writes the exceptions next to a Falco instance
func (c *Cluster) apply(ctx context.Context, namespace string, desired *fleet.Desired, now time.Time) error {
	var rules []interface{}
	if err := json.Unmarshal(desired.Rules, &rules); err != nil {
		return fmt.Errorf("unreadable rules: %w", err)
	}
	file := &unstructured.Unstructured{Object: map[string]interface{}{
		"spec": map[string]interface{}{"priority": int64(rulesPriority), "inlineRules": rules},
	}}
	file.SetGroupVersionKind(rulesfileResource.GroupVersion().WithKind("Rulesfile"))
	file.SetNamespace(namespace)
	file.SetName(rulesfileName)
	file.SetLabels(map[string]string{managedByLabel: managedBy})
	file.SetAnnotations(map[string]string{
		revisionAnnotation: desired.Revision,
		appliedAnnotation:  now.UTC().Format(time.RFC3339),
	})
	_, err := c.client.Resource(rulesfileResource).Namespace(namespace).Apply(ctx, rulesfileName, file,
		metav1.ApplyOptions{FieldManager: fieldManager, Force: true})
	return err
}

func (c *Cluster) remove(ctx context.Context, namespace string) error {
	err := c.client.Resource(rulesfileResource).Namespace(namespace).Delete(ctx, rulesfileName, metav1.DeleteOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// failure returns why a Falco pod does not run although it has started since the
// given time, or "" when it is fine
func failure(pod *corev1.Pod, since time.Time) string {
	status := statusOf(pod)
	if status == nil || status.Ready {
		return ""
	}
	terminated := status.State.Terminated
	if terminated == nil {
		terminated = status.LastTerminationState.Terminated
	}
	// Above 128 it was killed by a signal, as when it runs out of memory. Falco
	// stops with 1 when it cannot load its rules.
	if terminated == nil || terminated.ExitCode == 0 || terminated.ExitCode > 128 || terminated.FinishedAt.Time.Before(since) {
		return ""
	}
	return fmt.Sprintf("Falco stopped with exit code %d on node %s after the exceptions were applied",
		terminated.ExitCode, pod.Spec.NodeName)
}
