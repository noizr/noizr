package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	metadatafake "k8s.io/client-go/metadata/fake"

	"noizr/pkg/inventory"
)

func webPod(name, image, imageID string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: object{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": object{"name": name, "namespace": "shop", "labels": object{"pod-template-hash": "abc"},
			"ownerReferences": []interface{}{object{"kind": "ReplicaSet", "name": "web-abc", "controller": true}}},
		"spec": object{"nodeName": "node-a", "containers": []interface{}{object{"name": "nginx", "image": image}}},
		"status": object{"containerStatuses": []interface{}{
			object{"name": "nginx", "containerID": "containerd://id-" + name, "imageID": imageID, "state": object{"running": object{}}},
			object{"name": "waiting", "state": object{"waiting": object{}}}}},
	}}
}

func scanResult(name, digest, updated string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: object{
		"apiVersion": "aquasecurity.github.io/v1alpha1", "kind": "VulnerabilityReport",
		"metadata": object{"name": name, "namespace": "shop", "resourceVersion": "1"},
		"report": object{"updateTimestamp": updated,
			"registry": object{"server": "index.docker.io"},
			"artifact": object{"repository": "library/nginx", "tag": "1.25", "digest": digest},
			"os":       object{"family": "debian", "name": "12.5"},
			"vulnerabilities": []interface{}{
				object{"vulnerabilityID": "CVE-1", "resource": "bash", "severity": "HIGH", "score": 7.5, "packagePURL": "pkg:deb/debian/bash@5"},
				object{"vulnerabilityID": "CVE-2", "resource": "stdlib", "severity": "CRITICAL", "class": "lang-pkgs", "target": "app/tool"}}},
	}}
}

// newInventory returns an inventory whose server lacks every image, and what it sends
func newInventory(t *testing.T, pods []runtime.Object, scans ...*unstructured.Unstructured) (*Inventory, *inventory.Containers, *[]*inventory.Image) {
	t.Helper()
	objects := append([]runtime.Object{}, pods...)
	scheme := metadatafake.NewTestScheme()
	if err := metav1.AddMetaToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	var metadata []runtime.Object
	for _, scan := range scans {
		objects = append(objects, scan)
		metadata = append(metadata, &metav1.PartialObjectMetadata{
			TypeMeta:   metav1.TypeMeta{APIVersion: scan.GetAPIVersion(), Kind: scan.GetKind()},
			ObjectMeta: metav1.ObjectMeta{Name: scan.GetName(), Namespace: scan.GetNamespace(), ResourceVersion: scan.GetResourceVersion()}})
	}
	sent, images := &inventory.Containers{}, &[]*inventory.Image{}
	return &Inventory{
		cluster: &Cluster{client: fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
			map[schema.GroupVersionResource]string{podResource: "PodList", reportResource: "VulnerabilityReportList"}, objects...)},
		metadata: metadatafake.NewSimpleMetadataClient(scheme, metadata...),
		reports:  map[string]scanReport{},
		post: func(_ context.Context, path string, in, out interface{}) error {
			if path == inventory.ImagePath {
				*images = append(*images, in.(*inventory.Image))
				return nil
			}
			*sent = *in.(*inventory.Containers)
			for _, image := range sent.Images {
				wanted := out.(*inventory.Wanted)
				wanted.Images = append(wanted.Images, image.Key)
			}
			return nil
		},
	}, sent, images
}

func TestReportsContainersWithTheirScans(t *testing.T) {
	const current, old = "sha256:aa", "sha256:bb"
	pods := []runtime.Object{
		webPod("web-1", "nginx:1.25", "docker.io/library/nginx@"+current),
		webPod("web-2", "nginx:1.25", "docker.io/library/nginx@"+current),
		webPod("other", "acme/other", ""),
	}
	inv, sent, images := newInventory(t, pods,
		scanResult("old", old, "2026-01-02T00:00:00Z"), scanResult("a", current, "2026-01-01T00:00:00Z"),
		scanResult("b", current, "2026-01-01T12:00:00Z"))
	if err := inv.step(context.Background()); err != nil {
		t.Fatal(err)
	}

	if len(sent.Containers) != 3 || len(sent.Nodes) != 1 || !sent.ScannerInstalled || len(sent.Problems) != 0 {
		t.Fatalf("sent %+v", sent)
	}
	for _, c := range sent.Containers {
		want := "docker.io/library/nginx@" + current
		if c.Pod == "other" {
			want = ""
		}
		if c.ImageKey != want || c.Target() != "shop/Deployment/web/nginx" || c.ID != "id-"+c.Pod {
			t.Errorf("container %+v", c)
		}
	}
	if len(sent.Images) != 1 || sent.Images[0].Version != "2026-01-01T12:00:00Z" || len(*images) != 1 {
		t.Fatalf("images %+v, uploads %d, want the latest scan once", sent.Images, len(*images))
	}
	image := (*images)[0]
	if v := image.Vulnerabilities; image.OS != "debian 12.5" || len(v) != 2 || v[0].Path != "app/tool" || v[0].System || !v[1].System || v[1].Score != 7.5 {
		t.Errorf("image %+v", image)
	}
}

func TestOwnerIsStable(t *testing.T) {
	owned := func(kind, name string) *corev1.Pod {
		controller := true
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "etcd-node-a", Labels: map[string]string{"pod-template-hash": "abc"}}}
		pod.Spec.NodeName = "node-a"
		if kind != "" {
			pod.OwnerReferences = []metav1.OwnerReference{{Kind: kind, Name: name, Controller: &controller}}
		}
		return pod
	}
	for _, tt := range []struct{ kind, name, wantKind, wantName string }{
		{"ReplicaSet", "web-abc", "Deployment", "web"}, {"ReplicaSet", "bare", "ReplicaSet", "bare"},
		{"Job", "backup-29384750", "CronJob", "backup"}, {"Job", "migrate", "Job", "migrate"},
		{"DaemonSet", "falco", "DaemonSet", "falco"}, {"Node", "node-a", "Pod", "etcd"}, {"", "", "Pod", "etcd-node-a"},
	} {
		if kind, name := ownerOf(owned(tt.kind, tt.name)); kind != tt.wantKind || name != tt.wantName {
			t.Errorf("%s %s: %s %s", tt.kind, tt.name, kind, name)
		}
	}
}

func TestReadsProcesses(t *testing.T) {
	proc := t.TempDir()
	container := strings.Repeat("ab", 32)
	add := func(pid, status, cmdline, cgroup, exe string) {
		dir := filepath.Join(proc, pid)
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string]string{"status": status, "cmdline": cmdline, "cgroup": cgroup} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if exe != "" {
			if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
				t.Fatal(err)
			}
		}
	}
	group := "0::/kubepods/pod1/cri-containerd-" + container + ".scope\n"
	add("1", "Name:\tsystemd\nPPid:\t0\nUid:\t0\t0\t0\t0\n", "/sbin/init\x00", "0::/init.scope\n", "/usr/lib/systemd/systemd")
	add("2", "Name:\tkthreadd\nPPid:\t0\nUid:\t0\t0\t0\t0\n", "", "0::/\n", "")
	add("9", "Name:\tkworker/0:1\nPPid:\t2\nUid:\t0\t0\t0\t0\n", "", "0::/\n", "")
	for _, pid := range []string{"20", "21"} {
		add(pid, "Name:\tapp\nState:\tS (sleeping)\nPPid:\t1\nUid:\t1\t101\t1\t1\n", "app\x00--password\x00hunter2hunter2\x00", group, "/app (deleted)")
	}
	add("22", "Name:\tgone\nState:\tZ (zombie)\nPPid:\t1\nUid:\t0\t0\t0\t0\n", "", group, "")
	add("23", "Name:\tpause\nPPid:\t1\nUid:\t0\t0\t0\t0\n", "/pause\x00", group, "/pause")

	processes, err := readProcesses(proc)
	if err != nil || len(processes) != 2 {
		t.Fatalf("processes %+v, err %v", processes, err)
	}
	want := inventory.Process{ContainerID: container, Name: "app", Exe: "/app", Cmdline: "app --password ***", UID: 101, Count: 2, Deleted: true}
	if processes[1] != want || processes[0].Name != "systemd" || processes[0].ContainerID != "" {
		t.Errorf("processes %+v", processes)
	}
}

func TestKeepsTryingUntilStopped(t *testing.T) {
	inv, sent, _ := newInventory(t, []runtime.Object{webPod("web-1", "nginx", "")})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	inv.run(ctx)
	if len(sent.Containers) != 1 {
		t.Fatalf("sent %+v", sent)
	}
}
