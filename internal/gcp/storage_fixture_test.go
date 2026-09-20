// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func storageFixturePlan(t *testing.T, prefixes ...string) bootstrap.CompiledPlan {
	t.Helper()
	return storagePermissionFixturePlan(t, false, prefixes...)
}

func storagePermissionFixturePlan(t *testing.T, staged bool, prefixes ...string) bootstrap.CompiledPlan {
	t.Helper()
	createdAt := storageTestNow.Add(-10 * time.Minute)
	configuration := validHarnessConfiguration(t, prefixes...)
	services := make([]observation.APIService, 0)
	for _, service := range bootstrap.RequiredAPIs() {
		services = append(services, observation.APIService{Name: service, State: observation.APIEnabled})
	}
	preflight, err := observation.NewHarnessPreflight(observation.Seed{
		Account: storageTestAccount, Project: storageTestProject, Region: storageTestRegion, Zone: "us-central1-a",
		GcloudVersion: observation.SupportedGcloudVersion, CompletenessPolicy: observation.GcloudCompletenessPolicy,
		ObservedAt: createdAt.Add(-time.Minute), ValidUntil: createdAt.Add(4 * time.Minute), Schemas: observation.RequiredSchemas(),
		Regions: []observation.Region{{Name: storageTestRegion, Availability: observation.AvailabilityUp, ProviderID: "projects/example-project/regions/us-central1"}},
		Zones:   []observation.Zone{{Name: "us-central1-a", Region: storageTestRegion, Availability: observation.AvailabilityUp, ProviderID: "projects/example-project/zones/us-central1-a"}},
		MachineTypes: []observation.MachineType{{Name: "e2-medium", Zone: "us-central1-a", GuestCPUs: 2, MemoryMiB: 4096,
			ProviderID: "projects/example-project/zones/us-central1-a/machineTypes/e2-medium"}},
		APIs: services, Exhaustive: true,
	})
	if err != nil {
		t.Fatalf("NewHarnessPreflight() error = %v", err)
	}
	request := bootstrap.CompileRequest{
		Configuration: configuration, Preflight: preflight, PlanID: "plan-0123456789abcdef",
		CreatedAt: createdAt, ExpiresAt: createdAt.Add(time.Hour), LocalPolicyHash: hexRepeat("a"), ApprovedPolicyHash: hexRepeat("a"),
		Pricing: bootstrap.PricingEvidence{MachineType: "e2-medium", Region: storageTestRegion, Zone: "us-central1-a", GuestCPUs: 2, MemoryMiB: 4096,
			DiskGiB: 100, Instances: 3, LifetimeSeconds: int64((8 * time.Hour) / time.Second), EstimatedRunMicros: 5_000_000, Currency: "USD",
			Components:     fixturePricingComponents(),
			PriceTableDate: "2026-09-09", PriceTableRevision: hexRepeat("b"), PriceTableRegions: []string{storageTestRegion},
			Sources: []bootstrap.PricingSource{{ID: "fixture", URL: "https://cloud.google.com/fixture-pricing", RetrievedAt: "2026-09-09", Selection: "fictional test pricing"}},
			Schema:  bootstrap.PricingSchemaV3, ObservedAt: createdAt.Add(-time.Minute), ValidUntil: createdAt.Add(4 * time.Minute)},
	}
	request.Pricing.Revision = revisionOf(t, request.Pricing)
	grants, err := bootstrap.ExpectedPermissionGrants(configuration, storageTestAccount)
	if err != nil {
		t.Fatalf("ExpectedPermissionGrants() unexpected error: %v", err)
	}
	request.Permissions = bootstrap.PermissionEvidence{Account: storageTestAccount, Project: storageTestProject, Schema: bootstrap.PermissionEvidenceSchemaV2,
		ObservedAt: createdAt.Add(-time.Minute), ValidUntil: createdAt.Add(4 * time.Minute), Grants: grants}
	if staged {
		request.Permissions.Schema = bootstrap.PermissionEvidenceSchemaV3
		request.Permissions.Grants, request.Permissions.Deferred, err = bootstrap.InitialPermissionCatalogue(configuration, storageTestAccount)
		if err != nil {
			t.Fatal(err)
		}
	}
	request.Permissions.Revision = revisionOf(t, request.Permissions)
	plan, err := bootstrap.Compile(request)
	if err != nil {
		t.Fatalf("bootstrap.Compile() error = %v", err)
	}
	return plan
}

func fixturePricingComponents() bootstrap.PricingComponents {
	estimate := func(amount int64, basis string) bootstrap.PricingComponentEstimate {
		return bootstrap.PricingComponentEstimate{AmountMicros: amount, SourceIDs: []string{"fixture"}, Basis: basis}
	}
	return bootstrap.PricingComponents{
		Compute: estimate(1_000_000, "maximum compute"), Disks: estimate(1_000_000, "maximum disks"),
		CloudNAT: estimate(500_000, "bounded NAT"), Scheduler: estimate(500_000, "bounded scheduler"),
		Run: estimate(500_000, "bounded Run"), Storage: estimate(500_000, "bounded storage"),
		Logging: estimate(500_000, "bounded logging"), TransientVerification: estimate(500_000, "bounded transient verification"),
	}
}

func revisionOf(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

func hexRepeat(character string) string {
	result := make([]byte, 64)
	for index := range result {
		result[index] = character[0]
	}
	return string(result)
}
