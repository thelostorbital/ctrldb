// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
)

func TestDiskGrowthInfrastructureUsagePreservesHistoricalPlan(t *testing.T) {
	r, seed := costUsageFixture(t, "e2-standard-2", false)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	original := p.JSON()
	future := r.Now.AddDate(0, 1, 0)
	if review, err := p.Review(future); err != nil || review.Validity == "current" {
		t.Fatal("fixture plan is not expired", err)
	}
	if _, err := p.InfrastructureUsageForShape(seed.MachineTypes[0], 60, future); err == nil {
		t.Fatal("old approval unexpectedly current")
	}
	base, err := p.InfrastructureUsageForShape(seed.MachineTypes[0], 60, r.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int64{base[3].Usage.Capacity, base[3].Usage.Capacity + 100} {
		got, err := p.DiskGrowthInfrastructureUsage(seed.MachineTypes[0], size, size+25, 31*24*3600, r.Now)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Current) != 4 || got.Current[0].Usage.Product != pricing.E2Core || got.Current[0].Usage.Capacity != 2 || got.Current[1].Usage.Product != pricing.E2Memory || got.Current[1].Usage.Capacity != 8192 || got.Current[2].Usage.Capacity != base[2].Usage.Capacity || got.Current[3].Usage.Capacity != size || got.Increment.ResourceID != "data-disk" || got.Increment.Usage.Product != got.Current[3].Usage.Product || got.Increment.Usage.Capacity != 25 {
			t.Fatal("incorrect existing capacity or growth increment", got)
		}
		for _, item := range append(got.Current, got.Increment) {
			if item.Usage.Seconds != 31*24*3600 {
				t.Fatal("lost charged interval")
			}
		}
		got.Current[0].Usage.Capacity = 999
	}
	if !bytes.Equal(p.JSON(), original) {
		t.Fatal("historical plan rewritten")
	}
	again, err := p.DiskGrowthInfrastructureUsage(seed.MachineTypes[0], base[3].Usage.Capacity, base[3].Usage.Capacity+1, 60, r.Now)
	if err != nil || again.Current[0].Usage.Capacity != 2 {
		t.Fatal("projection aliased source", err)
	}
}

func TestDiskGrowthInfrastructureUsageRejectsInvalidInputs(t *testing.T) {
	r, seed := costUsageFixture(t, "e2-standard-2", false)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	base, err := p.InfrastructureUsageForShape(seed.MachineTypes[0], 60, r.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"zero plan", "before approval", "expired approval", "zero time", "wrong zone", "wrong project", "cpu", "memory", "shared", "deprecated", "different name", "zero size", "below original", "shrink", "same size", "oversize", "zero interval", "short interval"} {
		t.Run(fault, func(t *testing.T) {
			plan, m, at, current, next, seconds := p, seed.MachineTypes[0], r.Now, base[3].Usage.Capacity, base[3].Usage.Capacity+1, int64(60)
			switch fault {
			case "zero plan":
				plan = Plan{}
			case "before approval":
				at = r.Now.Add(-time.Second)
			case "expired approval":
				at = r.Now.AddDate(0, 1, 0)
			case "zero time":
				at = time.Time{}
			case "wrong zone":
				m.Zone = "us-central1-z"
			case "wrong project":
				m.ProviderID = "projects/other-project/zones/" + m.Zone + "/machineTypes/" + m.Name
			case "cpu":
				m.GuestCPUs++
			case "memory":
				m.MemoryMiB++
			case "shared":
				m.SharedCPU = true
			case "deprecated":
				m.Deprecated = true
			case "different name":
				m.Name = "e2-standard-4"
			case "zero size":
				current = 0
			case "below original":
				current--
			case "shrink":
				next = current - 1
			case "same size":
				next = current
			case "oversize":
				next = 65537
			case "zero interval":
				seconds = 0
			case "short interval":
				seconds = 59
			}
			if _, err := plan.DiskGrowthInfrastructureUsage(m, current, next, seconds, at); err == nil {
				t.Fatal("invalid projection accepted")
			}
		})
	}
	if _, err := (Plan{}).DiskGrowthInfrastructureUsage(observation.MachineType{}, 100, 101, 60, r.Now); err == nil {
		t.Fatal("empty evidence")
	}
}
