package main

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/metadata"

	"noizr/pkg/inventory"
	"noizr/pkg/logger"
	"noizr/pkg/metrics"
)

// The scan results of Trivy Operator, github.com/aquasecurity/trivy-operator
var reportResource = schema.GroupVersionResource{Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "vulnerabilityreports"}

const (
	// Pages keep the memory low in large clusters
	podPage    = 250
	reportPage = 500

	inventoryInterval = time.Minute
	// retryInterval is short, as noizr often starts at the same time
	retryInterval = 10 * time.Second
	// inventoryTimeout limits one round. A first round can have hundreds of images.
	inventoryTimeout = 10 * time.Minute
)

// post sends a request to noizr and reads the answer into out, unless that is nil
type post func(ctx context.Context, path string, in, out interface{}) error

// Inventory reports the containers of a cluster and the scans of their images
type Inventory struct {
	cluster  *Cluster
	metadata metadata.Interface
	post     post
	// reports are the scan results seen so far, by namespace and name
	reports map[string]scanReport
}

// scanReport is what identifies a scan result. The vulnerabilities can take many
// megabytes, so they are only read to be sent.
type scanReport struct {
	namespace, name, resourceVersion string
	// key identifies the image, by its digest if that is known. ref is its name and tag.
	key, ref, digest string
	version          string
}

// run reports until ctx is canceled
func (i *Inventory) run(ctx context.Context) {
	for {
		wait := inventoryInterval
		round, cancel := context.WithTimeout(ctx, inventoryTimeout)
		err := i.step(round)
		cancel()
		if err != nil && ctx.Err() == nil {
			logger.Logger.Errorf("Failed to report the containers: %v", err)
			metrics.RecordError("agent", "inventory")
			wait = retryInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (i *Inventory) step(ctx context.Context) error {
	containers, digests, nodes, err := i.containers(ctx)
	if err != nil {
		return fmt.Errorf("list pods: %w", err)
	}
	message := &inventory.Containers{Containers: containers, Images: []inventory.ImageVersion{}, Nodes: nodes, ScannerInstalled: true}
	err = i.readReports(ctx)
	switch {
	case apierrors.IsNotFound(err) || meta.IsNoMatchError(err):
		message.ScannerInstalled = false
	case err != nil:
		message.Problems = append(message.Problems, fmt.Sprintf("Cannot read the vulnerability reports: %v", err))
	}

	scans := map[string]scanReport{}
	find := i.scanFinder()
	for n := range containers {
		scan, found := find(&containers[n], digests[n])
		if !found {
			continue
		}
		containers[n].ImageKey = scan.key
		if _, listed := scans[scan.key]; !listed {
			scans[scan.key] = scan
			message.Images = append(message.Images, inventory.ImageVersion{Key: scan.key, Version: scan.version})
		}
	}

	var wanted inventory.Wanted
	if err := i.post(ctx, inventory.ContainersPath, message, &wanted); err != nil {
		return err
	}
	for _, key := range wanted.Images {
		scan, known := scans[key]
		if !known {
			continue
		}
		_, image, err := i.readReport(ctx, scan.namespace, scan.name)
		if apierrors.IsNotFound(err) {
			continue // the next scan replaces it
		}
		if err != nil {
			return fmt.Errorf("read vulnerability report %s/%s: %w", scan.namespace, scan.name, err)
		}
		if image.Key != key {
			continue // changed in the meantime
		}
		if err := i.post(ctx, inventory.ImagePath, image, nil); err != nil {
			return err
		}
	}
	return nil
}

// containers lists the running containers with the digests of their images, and
// the machines
func (i *Inventory) containers(ctx context.Context) (containers []inventory.Container, digests, nodes []string, err error) {
	containers, nodes = []inventory.Container{}, []string{}
	options := metav1.ListOptions{Limit: podPage}
	for {
		page, err := i.cluster.client.Resource(podResource).List(ctx, options)
		if err != nil {
			return nil, nil, nil, err
		}
		for n := range page.Items {
			var pod corev1.Pod
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(page.Items[n].Object, &pod); err != nil {
				return nil, nil, nil, err
			}
			if pod.Spec.NodeName != "" && !slices.Contains(nodes, pod.Spec.NodeName) {
				nodes = append(nodes, pod.Spec.NodeName)
			}
			kind, owner := ownerOf(&pod)
			// Sidecars are init containers that keep running
			for _, statuses := range [][]corev1.ContainerStatus{
				pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses, pod.Status.EphemeralContainerStatuses} {
				for _, status := range statuses {
					if status.State.Running == nil {
						continue
					}
					_, id, _ := strings.Cut(status.ContainerID, "://")
					containers = append(containers, inventory.Container{
						ID: id, Name: status.Name, Namespace: pod.Namespace, Pod: pod.Name, Node: pod.Spec.NodeName,
						OwnerKind: kind, OwnerName: owner, Image: imageOf(&pod, status.Name, status.Image)})
					_, digest, _ := strings.Cut(status.ImageID, "@")
					digests = append(digests, digest)
				}
			}
		}
		if options.Continue = page.GetContinue(); options.Continue == "" {
			return containers, digests, nodes, nil
		}
	}
}

// imageOf returns the image as the pod names it. The status may hold only an ID.
func imageOf(pod *corev1.Pod, container, fallback string) string {
	for _, containers := range [][]corev1.Container{pod.Spec.Containers, pod.Spec.InitContainers} {
		for _, c := range containers {
			if c.Name == container {
				return c.Image
			}
		}
	}
	return fallback
}

var cronJobRun = regexp.MustCompile(`^(.+)-\d{8,}$`)

// ownerOf returns what a pod belongs to, under a name that stays the same when it
// is updated or runs again
func ownerOf(pod *corev1.Pod) (kind, name string) {
	owner := metav1.GetControllerOf(pod)
	if owner == nil {
		return "Pod", pod.Name
	}
	switch owner.Kind {
	case "Node": // a static pod
		return "Pod", strings.TrimSuffix(pod.Name, "-"+pod.Spec.NodeName)
	case "ReplicaSet":
		if name, found := strings.CutSuffix(owner.Name, "-"+pod.Labels["pod-template-hash"]); found {
			return "Deployment", name
		}
	case "Job":
		if match := cronJobRun.FindStringSubmatch(owner.Name); match != nil {
			return "CronJob", match[1]
		}
	}
	return owner.Kind, owner.Name
}

// scanFinder returns a function that finds the scan of a container's image. The
// name is used if the scanner did not learn the digest.
func (i *Inventory) scanFinder() func(c *inventory.Container, digest string) (scanReport, bool) {
	byDigest, byRef := map[string]scanReport{}, map[string]scanReport{}
	add := func(index map[string]scanReport, key string, scan scanReport) {
		// The versions are times, so that the later one is greater. The name makes
		// the choice between equal ones stable.
		have, found := index[key]
		if key != "" && (!found || scan.version > have.version || (scan.version == have.version && scan.name < have.name)) {
			index[key] = scan
		}
	}
	for _, scan := range i.reports {
		add(byDigest, scan.digest, scan)
		add(byRef, scan.ref, scan)
	}
	return func(c *inventory.Container, digest string) (scanReport, bool) {
		if scan, found := byDigest[digest]; found && digest != "" {
			return scan, true
		}
		scan, found := byRef[inventory.NormalizeImage(c.Image)]
		return scan, found
	}
}

// readReports updates the list of scan results. Only new and changed ones are read.
func (i *Inventory) readReports(ctx context.Context) error {
	seen := map[string]bool{}
	options := metav1.ListOptions{Limit: reportPage}
	for {
		page, err := i.metadata.Resource(reportResource).List(ctx, options)
		if err != nil {
			return err
		}
		for n := range page.Items {
			item := &page.Items[n]
			id := item.Namespace + "/" + item.Name
			seen[id] = true
			if i.reports[id].resourceVersion == item.ResourceVersion {
				continue
			}
			scan, _, err := i.readReport(ctx, item.Namespace, item.Name)
			if apierrors.IsNotFound(err) {
				continue
			}
			if err != nil {
				return err
			}
			scan.resourceVersion = item.ResourceVersion
			i.reports[id] = scan
		}
		if options.Continue = page.GetContinue(); options.Continue == "" {
			break
		}
	}
	for id := range i.reports {
		if !seen[id] {
			delete(i.reports, id)
		}
	}
	return nil
}

func (i *Inventory) readReport(ctx context.Context, namespace, name string) (scanReport, *inventory.Image, error) {
	item, err := i.cluster.client.Resource(reportResource).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return scanReport{}, nil, err
	}
	var content struct {
		Report struct {
			UpdateTimestamp metav1.Time `json:"updateTimestamp"`
			Registry        struct {
				Server string `json:"server"`
			} `json:"registry"`
			Artifact struct {
				Repository string `json:"repository"`
				Digest     string `json:"digest"`
				Tag        string `json:"tag"`
			} `json:"artifact"`
			OS struct {
				Eosl   bool   `json:"eosl"`
				Family string `json:"family"`
				Name   string `json:"name"`
			} `json:"os"`
			Vulnerabilities []struct {
				ID        string   `json:"vulnerabilityID"`
				Resource  string   `json:"resource"`
				Installed string   `json:"installedVersion"`
				Fixed     string   `json:"fixedVersion"`
				Severity  string   `json:"severity"`
				Title     string   `json:"title"`
				Link      string   `json:"primaryLink"`
				Score     *float64 `json:"score"`
				Target    string   `json:"target"`
				Class     string   `json:"class"`
				Path      string   `json:"packagePath"`
				PURL      string   `json:"packagePURL"`
			} `json:"vulnerabilities"`
		} `json:"report"`
	}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &content); err != nil {
		return scanReport{}, nil, err
	}

	report := &content.Report
	repository := report.Artifact.Repository
	if report.Registry.Server != "" {
		repository = report.Registry.Server + "/" + repository
	}
	ref := repository
	if report.Artifact.Tag != "" {
		ref += ":" + report.Artifact.Tag
	}
	scan := scanReport{namespace: namespace, name: name, digest: report.Artifact.Digest,
		ref: inventory.NormalizeImage(ref), version: report.UpdateTimestamp.UTC().Format(time.RFC3339)}
	if report.Artifact.Digest != "" {
		scan.key = inventory.NormalizeImage(repository + "@" + report.Artifact.Digest)
		if report.Artifact.Tag == "" {
			scan.ref = scan.key
		}
	} else {
		scan.key = scan.ref
	}
	image := &inventory.Image{Summary: inventory.Summary{
		Key: scan.key, Version: scan.version, ScannedAt: report.UpdateTimestamp.UTC(),
		OS: strings.TrimSpace(report.OS.Family + " " + report.OS.Name), EndOfLife: report.OS.Eosl}}
	for _, v := range report.Vulnerabilities {
		flaw := inventory.Vulnerability{ID: v.ID, Severity: v.Severity, Package: v.Resource,
			Installed: v.Installed, Fixed: v.Fixed, Title: v.Title, Link: v.Link,
			System: v.Class == "os-pkgs" || systemPackage.MatchString(v.PURL)}
		if v.Score != nil {
			flaw.Score = *v.Score
		}
		if !flaw.System {
			// The target of a compiled program is its file. Other targets are names
			// like "Java", which never equal the path of a program.
			if flaw.Path = v.Path; flaw.Path == "" {
				flaw.Path = v.Target
			}
		}
		image.Vulnerabilities = append(image.Vulnerabilities, flaw)
	}
	image.Normalize()
	return scan, image, nil
}

var systemPackage = regexp.MustCompile(`^pkg:(?:deb|apk|rpm|alpm)/`)
