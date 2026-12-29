// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
)

func TestPlanInfrastructureShapeProjectionPreservesPlanBoundaries(t *testing.T) {
	r, seed := costUsageFixture(t, "e2-standard-2", false)
	compiled, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := Parse(compiled.JSON())
	if err != nil {
		t.Fatal(err)
	}
	for _, plan := range []Plan{compiled, imported} {
		for _, seconds := range []int64{60, 3600, 31 * 24 * 3600} {
			want, err := plan.InfrastructureUsage(r.Inventory, seconds, r.Now)
			if err != nil {
				t.Fatal(err)
			}
			got, err := plan.InfrastructureUsageForShape(seed.MachineTypes[0], seconds, r.Now)
			if err != nil || !slices.Equal(got, want) {
				t.Fatal("shape projection changed reviewed quantities", got, want, err)
			}
			got[2].Usage.Capacity = 0
			again, err := plan.InfrastructureUsageForShape(seed.MachineTypes[0], seconds, r.Now)
			if err != nil || !slices.Equal(again, want) {
				t.Fatal("returned projection changed the plan", err)
			}
		}
	}
	review, err := compiled.Review(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"before", "expired", "zero time", "short interval", "changed shape", "unsealed plan", "changed plan", "missing disks"} {
		t.Run(fault, func(t *testing.T) {
			plan, machine, seconds, at := compiled, seed.MachineTypes[0], int64(60), r.Now
			switch fault {
			case "before":
				at = at.Add(-time.Nanosecond)
			case "expired":
				at = review.ExpiresAt
			case "zero time":
				at = time.Time{}
			case "short interval":
				seconds = 59
			case "changed shape":
				machine.MemoryMiB++
			case "unsealed plan":
				plan = Plan{encoded: compiled.JSON()}
			case "changed plan":
				plan.encoded = bytes.Clone(plan.encoded)
				plan.encoded[0] = '!'
			case "missing disks":
				withoutImage := r
				withoutImage.BootImage = nil
				plan, err = Compile(withoutImage)
				if err != nil {
					t.Fatal(err)
				}
			}
			if got, err := plan.InfrastructureUsageForShape(machine, seconds, at); err == nil || len(got) != 0 {
				t.Fatal("invalid projection returned quantities", fault, got, err)
			}
		})
	}
	// The shape-only projection relies on Compile/Parse binding these fields to
	// the manifest. Rehashing a foreign shape or project cannot create that seal.
	for _, fault := range []string{"machine", "zone", "project"} {
		t.Run("import/"+fault, func(t *testing.T) {
			var wire planWire
			if err := json.Unmarshal(compiled.JSON(), &wire); err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "machine":
				wire.PricingShape.Name = "e2-standard-4"
			case "zone":
				wire.PricingShape.Zone = "us-central1-b"
			case "project":
				wire.Project = "other-project"
			}
			if _, err := Parse(rehashReview(t, wire)); err == nil {
				t.Fatal("rehashed foreign projection accepted")
			}
		})
	}
}

func costUsageFixture(t *testing.T, name string, shared bool) (Request, observation.Seed) {
	t.Helper()
	r, seed := requestFixture(t)
	var manifest map[string]any
	if err := json.Unmarshal(r.Configuration.Manifest().JSON(), &manifest); err != nil {
		t.Fatal(err)
	}
	manifest["spec"].(map[string]any)["host"].(map[string]any)["machineType"] = name
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.DecodeManifest(encoded)
	if err != nil {
		t.Fatal(err)
	}
	r.Configuration, err = config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	seed.MachineTypes = []observation.MachineType{{Name: name, Zone: r.Configuration.Zone(), GuestCPUs: 2, MemoryMiB: 8192, SharedCPU: shared, ProviderID: "projects/" + r.Configuration.Project() + "/zones/" + r.Configuration.Zone() + "/machineTypes/" + name}}
	r.Inventory, err = observation.NewProvisioningInventory(seed, r.Configuration.Revision())
	if err != nil {
		t.Fatal(err)
	}
	r.BootImage = diskImageFixture(t, r)
	return r, seed
}

func TestPlanInfrastructureUsageUsesReviewedDisksAndObservedShape(t *testing.T) {
	r, _ := costUsageFixture(t, "e2-standard-2", false)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	usage, err := p.InfrastructureUsage(r.Inventory, 31*24*3600, r.Now)
	if err != nil {
		t.Fatal(err)
	}
	if len(usage) != 4 || usage[0].ResourceID != "instance" || usage[0].Usage.Product != pricing.E2Core || usage[0].Usage.Capacity != 2 || usage[1].Usage.Product != pricing.E2Memory || usage[1].Usage.Capacity != 8192 {
		t.Fatal("machine usage differs from observed shape", usage)
	}
	for i, id := range []string{"boot-disk", "data-disk"} {
		request, err := p.DiskRequest(id, r.Now)
		if err != nil {
			t.Fatal(err)
		}
		var body diskInsertBody
		if err := json.Unmarshal(request.Body, &body); err != nil {
			t.Fatal(err)
		}
		if usage[i+2].ResourceID != id || body.SizeGb != strconv.FormatInt(usage[i+2].Usage.Capacity, 10) || usage[i+2].Usage.CapacityUnit != "GiB" {
			t.Fatal("disk projection lost allocated capacity")
		}
	}
	for _, item := range usage {
		if item.Usage.Seconds != 31*24*3600 {
			t.Fatal("duration changed")
		}
		if _, _, err := item.Usage.BaseQuantity(); err != nil {
			t.Fatal(err)
		}
	}
	usage[0].Usage.Capacity = 999
	again, err := p.InfrastructureUsage(r.Inventory, 60, r.Now)
	if err != nil || again[0].Usage.Capacity != 2 {
		t.Fatal("projection aliases source")
	}
}

func TestPlanInfrastructureUsageRefusesStaleOrChangedEvidence(t *testing.T) {
	r, seed := costUsageFixture(t, "e2-standard-2", false)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, seconds := range []int64{-1, 0, 59} {
		if _, err := p.InfrastructureUsage(r.Inventory, seconds, r.Now); err == nil {
			t.Fatal("uncharged interval accepted")
		}
	}
	for _, at := range []time.Time{time.Time{}, r.Now.Add(-time.Second), r.Inventory.ValidUntil()} {
		if _, err := p.InfrastructureUsage(r.Inventory, 60, at); err == nil {
			t.Fatal("invalid time accepted")
		}
	}
	seed.MachineTypes[0].MemoryMiB = 16384
	changed, err := observation.NewProvisioningInventory(seed, r.Configuration.Revision())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.InfrastructureUsage(changed, 60, r.Now); err == nil {
		t.Fatal("changed machine shape accepted under old plan")
	}
	if _, err := (Plan{}).InfrastructureUsage(r.Inventory, 60, r.Now); err == nil {
		t.Fatal("empty plan accepted")
	}
	if _, err := p.InfrastructureUsage(observation.ProvisioningInventory{}, 60, r.Now); err == nil {
		t.Fatal("empty inventory accepted")
	}
	r.BootImage = nil
	withoutDisks, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := withoutDisks.InfrastructureUsage(r.Inventory, 60, r.Now); err == nil {
		t.Fatal("missing reviewed disks omitted from usage")
	}
}

func TestPlanInfrastructureUsageRejectsUnmappedMachinePrices(t *testing.T) {
	for _, tc := range []struct {
		name   string
		shared bool
	}{
		{"e2-medium", true}, {"e2-custom-2-8192", false}, {"n2-standard-2", false}, {"e2-standard-2", true}, {"e2-standard-4", false},
	} {
		r, _ := costUsageFixture(t, tc.name, tc.shared)
		p, err := Compile(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.InfrastructureUsage(r.Inventory, 60, r.Now); err == nil {
			t.Fatalf("unmapped/mismatched machine %s accepted", tc.name)
		}
	}
}

func TestPlanInfrastructurePricingToleratesUnrelatedInventoryButRejectsTargetCollision(t *testing.T) {
	r, seed := costUsageFixture(t, "e2-standard-2", false)
	plan, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(plan.JSON())
	if err != nil {
		t.Fatal(err)
	}
	name := "unrelated-vm"
	resource := observation.Resource{Kind: observation.ResourceInstance, Name: name, Project: r.Configuration.Project(), Location: r.Configuration.Zone(), ProviderID: "projects/" + r.Configuration.Project() + "/zones/" + r.Configuration.Zone() + "/instances/" + name}
	seed.Resources = append(seed.Resources, resource)
	inventory, err := observation.NewProvisioningInventory(seed, r.Configuration.Revision())
	if err != nil {
		t.Fatal(err)
	}
	if inventory.Revision() == r.Inventory.Revision() {
		t.Fatal("fixture did not change inventory")
	}
	if _, err := parsed.InfrastructureUsage(inventory, 3600, r.Now); err != nil {
		t.Fatal("unrelated VM blocked read-only pricing", err)
	}
	var oldWire planWire
	if json.Unmarshal(plan.JSON(), &oldWire) != nil {
		t.Fatal("old plan fixture")
	}
	oldWire.PricingShape = nil
	oldPlan, err := Parse(rehashReview(t, oldWire))
	if err != nil {
		t.Fatal("older review rejected", err)
	}
	if _, err := oldPlan.InfrastructureUsage(r.Inventory, 3600, r.Now); err != nil {
		t.Fatal("older unchanged inventory rejected", err)
	}
	if _, err := oldPlan.InfrastructureUsage(inventory, 3600, r.Now); err == nil {
		t.Fatal("older review without shape pin accepted inventory drift")
	}
	review, err := plan.Review(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range review.Resources {
		if target.ID == "instance" {
			resource.Name = target.Name
			resource.ProviderID = "projects/" + r.Configuration.Project() + "/zones/" + r.Configuration.Zone() + "/instances/" + target.Name
		}
	}
	seed.Resources = append(seed.Resources, resource)
	inventory, err = observation.NewProvisioningInventory(seed, r.Configuration.Revision())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.InfrastructureUsage(inventory, 3600, r.Now); err == nil {
		t.Fatal("target collision accepted")
	}
}
