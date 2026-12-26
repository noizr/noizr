package inventory

import "testing"

func TestNormalizeImage(t *testing.T) {
	for image, want := range map[string]string{
		"nginx":                             "docker.io/library/nginx:latest",
		"index.docker.io/library/nginx:1.2": "docker.io/library/nginx:1.2",
		"acme/web:1":                        "docker.io/acme/web:1",
		"localhost:5000/web":                "localhost:5000/web:latest",
		"ghcr.io/a/b:1@sha256:ab":           "ghcr.io/a/b@sha256:ab",
	} {
		if got := NormalizeImage(image); got != want {
			t.Errorf("%s: %s, want %s", image, got, want)
		}
	}
}

func TestAffects(t *testing.T) {
	for _, tt := range []struct {
		pkg, path string
		system    bool
		process   Process
		want      bool
	}{
		{"bash", "", true, Process{Exe: "/usr/bin/bash", Name: "sh"}, true},
		{"python3.11-minimal", "", true, Process{Exe: "/usr/bin/python3.11"}, true},
		{"python3", "", true, Process{Exe: "/usr/bin/python3.11"}, true},
		{"python2.7", "", true, Process{Exe: "/usr/bin/python3.11"}, false},
		{"python3-pip", "", true, Process{Exe: "/usr/bin/python3"}, false},
		{"busybox", "", true, Process{Exe: "/bin/busybox", Name: "sh"}, true},
		{"curl", "", true, Process{Name: "curl"}, true},
		{"libc6", "", true, Process{Exe: "/usr/bin/bash"}, false},
		{"stdlib", "usr/local/bin/app", false, Process{Exe: "/usr/local/bin/app"}, true},
		{"stdlib", "usr/local/bin/other", false, Process{Exe: "/usr/local/bin/app"}, false},
		{"node", "", false, Process{Exe: "/usr/bin/node"}, false},
		{"log4j-core", "app/app.jar/BOOT-INF/lib/log4j-core.jar", false,
			Process{Exe: "/usr/bin/java", Cmdline: "java -jar /app/app.jar"}, true},
		{"", "", true, Process{}, false},
	} {
		v := Vulnerability{Package: tt.pkg, Path: tt.path, System: tt.system}
		if got := v.Affects(&tt.process); got != tt.want {
			t.Errorf("%s %s affects %+v: %v", tt.pkg, tt.path, tt.process, got)
		}
	}
}

func TestFindings(t *testing.T) {
	image := &Image{Vulnerabilities: []Vulnerability{
		{ID: "CVE-1", Severity: "LOW", Package: "bash", System: true, Fixed: "2"},
		{ID: "CVE-2", Severity: "CRITICAL", Package: "zlib", System: true, Link: "javascript:alert(1)"},
		{ID: "CVE-3", Severity: "critical", Package: "ssl", System: true, Fixed: "2"},
		{ID: "CVE-3", Severity: "critical", Package: "ssl", System: true, Fixed: "2"},
		{ID: "CVE-4", Severity: "weird", Package: "x"},
		{ID: "CVE-5", Severity: "UNKNOWN", Score: 8.1, Package: "y"},
	}}
	image.Normalize()
	if image.Counts != (Counts{Critical: 2, High: 1, Low: 1, Unknown: 1}) || image.Fixable != (Counts{Critical: 1, Low: 1}) {
		t.Fatalf("counts %+v, fixable %+v", image.Counts, image.Fixable)
	}
	if v := image.Vulnerabilities; v[0].ID != "CVE-3" || v[1].Link != "" {
		t.Fatalf("unexpected order or link: %+v", v)
	}
	f := FindingsFor(image, []Process{{Exe: "/bin/bash"}})
	if len(f.Involved) != 1 || f.Involved[0].ID != "CVE-1" || len(f.Others) != 3 {
		t.Fatalf("findings %+v", f)
	}
	if FindingsFor(nil, nil) != nil {
		t.Fatal("findings without a scan")
	}
}

func TestFindsContainers(t *testing.T) {
	index := NewIndex([]Container{
		{ID: "0123456789abcdef", Namespace: "shop", Pod: "web-1", Name: "nginx", Image: "nginx:1.25"},
	})
	for _, tt := range []struct {
		place Place
		want  bool
	}{
		{Place{ContainerID: "0123456789ab"}, true},
		{Place{ContainerID: "ffffffffffff"}, false},
		{Place{ContainerID: "ffffffffffff", Namespace: "shop", Pod: "web-1", Container: "nginx"}, true},
		{Place{ContainerID: "ffffffffffff", Namespace: "shop", Pod: "web-0", Container: "nginx",
			Repository: "docker.io/library/nginx", Tag: "1.25"}, true},
		{Place{Namespace: "shop", Pod: "web-0", Container: "nginx", Repository: "docker.io/library/nginx", Tag: "1.24"}, false},
		{Place{ContainerID: "host"}, false},
	} {
		if got := index.Find(tt.place) != nil; got != tt.want {
			t.Errorf("%+v: found %v", tt.place, got)
		}
	}
}
