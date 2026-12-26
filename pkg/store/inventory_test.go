package store

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"noizr/pkg/inventory"
)

func TestInventoryFollowsTheCluster(t *testing.T) {
	ctx := context.Background()
	s, err := NewRedisStore(miniredis.RunT(t).Addr(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	report := func(key string, versions ...inventory.ImageVersion) []string {
		t.Helper()
		missing, err := s.SaveContainers(ctx, "prod", &inventory.Containers{
			Containers: []inventory.Container{{ID: "c1", ImageKey: key}}, Images: versions, Nodes: []string{"a"}})
		if err != nil {
			t.Fatal(err)
		}
		return missing
	}
	first := inventory.ImageVersion{Key: "k", Version: "1"}

	if missing := report("k", first); len(missing) != 1 {
		t.Fatalf("missing %v", missing)
	}
	if err := s.SaveImage(ctx, "prod", &inventory.Image{Summary: inventory.Summary{Key: "k", Version: "1"}}); err != nil {
		t.Fatal(err)
	}
	if missing := report("k", first); len(missing) != 0 {
		t.Fatalf("missing %v although it is stored", missing)
	}

	report("") // the scanner deleted its report to scan again
	if containers, err := s.GetContainers(ctx, "prod"); err != nil || containers.Containers[0].ImageKey != "k" {
		t.Fatalf("containers %+v, err %v: the last scan was lost", containers, err)
	}
	if missing := report("k", inventory.ImageVersion{Key: "k", Version: "2"}); len(missing) != 1 {
		t.Fatalf("missing %v, want the new scan", missing)
	}

	report("other")
	if image, err := s.GetImage(ctx, "prod", "k"); err != nil || image != nil {
		t.Fatalf("image %+v, err %v: it is not used any more", image, err)
	}

	now := time.Now()
	for _, machine := range []inventory.Processes{{Node: "a", ReportedAt: now}, {Node: "b", ReportedAt: now}} {
		if err := s.SaveProcesses(ctx, "prod", &machine); err != nil {
			t.Fatal(err)
		}
	}
	report("") // machine b is gone
	if machines, err := s.ListProcesses(ctx, "prod", now); err != nil || len(machines) != 1 || machines[0].Node != "a" {
		t.Fatalf("machines %+v, err %v", machines, err)
	}
	if machines, _ := s.ListProcesses(ctx, "prod", now.Add(time.Hour)); len(machines) != 0 {
		t.Fatalf("machines %+v stopped reporting", machines)
	}
}
