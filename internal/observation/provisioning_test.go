// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package observation

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func provisioningSeed() Seed {
	s := validSeed()
	s.Schemas = ProvisioningSchemas()
	s.APIs = nil
	for _, name := range ProvisioningInventoryAPIs() {
		s.APIs = append(s.APIs, APIService{Name: name, State: APIEnabled})
	}
	return s
}

func TestProvisioningInventoryCannotClaimUnobservedAbsence(t *testing.T) {
	seed := provisioningSeed()
	value, err := NewProvisioningInventory(seed, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []ResourceKind{ResourceRunJob, ResourceSchedulerJob, ResourceSnapshot, ResourceResourcePolicy, ResourceBucket} {
		if absent, err := value.ProvesAbsenceAt(kind, "absent", seed.ObservedAt); err == nil || absent {
			t.Fatal("unobserved/global absence accepted", kind)
		}
	}
	if absent, err := value.ProvesAbsenceAt(ResourceInstance, "absent", seed.ObservedAt); err != nil || !absent {
		t.Fatal("in-scope absence rejected", err)
	}
	for _, now := range []time.Time{seed.ObservedAt.Add(-time.Nanosecond), seed.ValidUntil} {
		if absent, err := value.ProvesAbsenceAt(ResourceInstance, "absent", now); err == nil || absent {
			t.Fatal("stale absence accepted")
		}
	}
	if _, err := NewHarnessPreflight(seed); err == nil {
		t.Fatal("scoped inventory promoted to exhaustive harness")
	}
}

func TestProvisioningInventoryRequiresClosedSourcesAndManifest(t *testing.T) {
	for _, fault := range []string{"missing source", "extra source", "partial", "foreign resource", "outside scope", "missing API", "manifest"} {
		t.Run(fault, func(t *testing.T) {
			seed := provisioningSeed()
			hash := strings.Repeat("a", 64)
			switch fault {
			case "missing source":
				seed.Schemas = seed.Schemas[1:]
			case "extra source":
				seed.Schemas = append(seed.Schemas, "gcloud-560/run-jobs-v1")
			case "partial":
				seed.Exhaustive = false
			case "foreign resource":
				seed.Resources = []Resource{{Kind: ResourceNetwork, Name: "foreign", Project: "foreign-project", Location: "global", ProviderID: provider("global/networks/foreign")}}
			case "outside scope":
				seed.Resources = []Resource{{Kind: ResourceSnapshot, Name: "snapshot", Project: testProject, Location: "global", ProviderID: provider("global/snapshots/snapshot")}}
			case "missing API":
				seed.APIs = seed.APIs[:1]
			case "manifest":
				hash = strings.Repeat("A", 64)
			}
			if _, err := NewProvisioningInventory(seed, hash); err == nil {
				t.Fatal("invalid inventory accepted")
			}
		})
	}
}

func TestProvisioningInventoryCanonicalAndDetached(t *testing.T) {
	seed := provisioningSeed()
	seed.Resources = []Resource{{Kind: ResourceNetwork, Name: "example-network", Project: testProject, Location: "global", ProviderID: provider("global/networks/example-network")}}
	first, err := NewProvisioningInventory(seed, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(seed.Schemas)
	slices.Reverse(seed.APIs)
	second, err := NewProvisioningInventory(seed, strings.Repeat("a", 64))
	if err != nil || first.Revision() != second.Revision() {
		t.Fatal("ordering changed semantic revision", err)
	}
	changed, err := NewProvisioningInventory(seed, strings.Repeat("b", 64))
	if err != nil || first.Revision() == changed.Revision() {
		t.Fatal("manifest drift retained inventory binding", err)
	}
	seed.Resources[0].Name = "tampered"
	returned := first.Resources()
	returned[0].Name = "tampered"
	firewall := first.Firewalls()
	firewall[0].SourceRanges[0] = "192.0.2.0/24"
	if first.Resources()[0].Name != "example-network" || first.Firewalls()[0].SourceRanges[0] == "192.0.2.0/24" {
		t.Fatal("inventory aliases mutable inputs or outputs")
	}
}

func TestProvisioningCustomRoleAbsenceRequiresRoleInventory(t *testing.T) {
	seed := provisioningSeed()
	value, err := NewProvisioningInventory(seed, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	if absent, err := value.ProvesAbsenceAt(ResourceCustomRole, "ctrldbEscrowWriter_example", seed.ObservedAt); err != nil || !absent {
		t.Fatal("complete role inventory not recognized", err)
	}
	seed.Schemas = slices.DeleteFunc(seed.Schemas, func(s string) bool { return s == "gcloud-560/iam-roles-v1" })
	if _, err := NewProvisioningInventory(seed, strings.Repeat("a", 64)); err == nil {
		t.Fatal("role absence without role source accepted")
	}
}
