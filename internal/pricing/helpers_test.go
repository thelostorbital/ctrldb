// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

const (
	testAccount = "operator@example.invalid"
	testProject = "example-project"
	testRegion  = "us-central1"
	testZone    = "us-central1-a"
	testMachine = "e2-medium"
)

var testNow = time.Date(2026, 9, 9, 12, 1, 0, 0, time.UTC)

// fictionalTableJSON prices a fictional region so golden values never depend
// on the embedded list prices.
const fictionalTableJSON = `{
	"schema": "ctrldb.ctrlboard.dev/price-table/v2",
	"tableDate": "2026-09-01",
	"currency": "USD",
	"sources": [
		{"id": "fixture", "url": "https://cloud.google.com/fixture-pricing", "retrievedAt": "2026-09-01", "selection": "fictional fixture table"}
	],
	"machines": [
		{"region": "us-central1", "name": "e2-medium", "guestCpus": 2, "memoryMiB": 4096, "hourNanos": 33503000, "sourceId": "fixture"},
		{"region": "us-central1", "name": "e2-standard-4", "guestCpus": 4, "memoryMiB": 16384, "hourNanos": 134012000, "sourceId": "fixture"}
	],
	"disks": [
		{"region": "us-central1", "type": "pd-balanced", "scope": "zonal", "gibHourNanos": 136986, "sourceId": "fixture"},
		{"region": "us-central1", "type": "pd-standard", "scope": "zonal", "gibHourNanos": 54795, "sourceId": "fixture"}
	],
	"components": [
		{"region": "us-central1", "kind": "cloud-nat", "amountMicros": 0, "basis": "fictional bounded NAT usage", "sourceId": "fixture"},
		{"region": "us-central1", "kind": "scheduler", "amountMicros": 0, "basis": "fictional bounded Scheduler usage", "sourceId": "fixture"},
		{"region": "us-central1", "kind": "run", "amountMicros": 0, "basis": "fictional bounded Run usage", "sourceId": "fixture"},
		{"region": "us-central1", "kind": "storage", "amountMicros": 0, "basis": "fictional bounded Storage usage", "sourceId": "fixture"},
		{"region": "us-central1", "kind": "logging", "amountMicros": 0, "basis": "fictional bounded logging usage", "sourceId": "fixture"},
		{"region": "us-central1", "kind": "transient-verification", "amountMicros": 0, "basis": "fictional bounded transient verification usage", "sourceId": "fixture"}
	]
}`

type capOverrides struct {
	machineType string
	diskGiB     int64
	instances   int
	lifetime    string
	usdCap      any
}

func defaultCaps() capOverrides {
	return capOverrides{machineType: testMachine, diskGiB: 100, instances: 3, lifetime: "8h", usdCap: 25}
}

func fictionalTable(t *testing.T) Table {
	t.Helper()

	table, err := ParseTable([]byte(fictionalTableJSON))
	if err != nil {
		t.Fatalf("ParseTable(fixture) unexpected error: %v", err)
	}
	return table
}

func harnessConfiguration(t *testing.T, caps capOverrides) config.HarnessConfiguration {
	t.Helper()

	manifest := fixtureManifest(t)
	metadata := nestedObject(t, manifest, "metadata")
	metadata["name"] = "disposable-test"
	metadata["class"] = "disposable"
	nestedObject(t, manifest, "spec")["testIsolation"] = map[string]any{
		"namePrefix":                config.TestResourcePrefix,
		"labels":                    map[string]any{"managed-by": "ctrldb", "environment": "disposable", "purpose": "test"},
		"operatorServiceAccount":    "ctrldb-test-operator@example-project.iam.gserviceaccount.com",
		"destructiveServiceAccount": "ctrldb-test-destructive@example-project.iam.gserviceaccount.com",
		"network": map[string]any{
			"vpc": "ctrldb-test-vpc", "subnet": "ctrldb-test-subnet", "cidr": "10.40.0.0/24", "nat": "ctrldb-test-nat",
		},
		"ciPrincipal": "principalSet://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/example-pool/attribute.repository/example-org/ctrldb",
		"caps": map[string]any{
			"maxMachineType": caps.machineType, "maxDiskGiB": caps.diskGiB, "maxInstances": caps.instances,
			"maxLifetime": caps.lifetime, "maxEstimatedUSDPerRun": caps.usdCap,
		},
		"monitoringTests": "manual-only",
	}
	nestedObject(t, manifest, "spec", "host")["serviceAccount"] = "ctrldb-test-vm@example-project.iam.gserviceaccount.com"
	reconciler := nestedObject(t, manifest, "spec", "reconciler")
	reconciler["schedulerJob"] = "ctrldb-test-wipe-schedule"
	reconciler["runJob"] = "ctrldb-test-wipe"
	reconciler["serviceAccount"] = "ctrldb-test-wipe@example-project.iam.gserviceaccount.com"

	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("json.Marshal(manifest) unexpected error: %v", err)
	}
	document, err := config.DecodeManifest(encoded)
	if err != nil {
		t.Fatalf("config.DecodeManifest() unexpected error: %v", err)
	}
	configuration, err := config.HarnessConfigurationFromManifest(document)
	if err != nil {
		t.Fatalf("config.HarnessConfigurationFromManifest() unexpected error: %v", err)
	}
	return configuration
}

func fixtureManifest(t *testing.T) map[string]any {
	t.Helper()

	encoded, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatalf("os.ReadFile(manifest fixture) unexpected error: %v", err)
	}
	document, err := config.DecodeManifestEnvelope(encoded)
	if err != nil {
		t.Fatalf("config.DecodeManifestEnvelope() unexpected error: %v", err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(document.JSON(), &manifest); err != nil {
		t.Fatalf("json.Unmarshal(manifest) unexpected error: %v", err)
	}
	return manifest
}

func nestedObject(t *testing.T, value map[string]any, path ...string) map[string]any {
	t.Helper()

	current := value
	for _, token := range path {
		next, ok := current[token].(map[string]any)
		if !ok {
			t.Fatalf("fixture path %q is not an object", path)
		}
		current = next
	}
	return current
}

func preflightSeed(machines []observation.MachineType) observation.Seed {
	required := bootstrap.RequiredAPIs()
	services := make([]observation.APIService, len(required))
	for index, service := range required {
		services[index] = observation.APIService{Name: service, State: observation.APIEnabled}
	}
	return observation.Seed{
		Account: testAccount, Project: testProject, Region: testRegion, Zone: testZone,
		GcloudVersion: observation.SupportedGcloudVersion, CompletenessPolicy: observation.GcloudCompletenessPolicy,
		ObservedAt: testNow.Add(-time.Minute), ValidUntil: testNow.Add(4 * time.Minute),
		Schemas:      observation.RequiredSchemas(),
		Regions:      []observation.Region{{Name: testRegion, Availability: observation.AvailabilityUp, ProviderID: provider("regions", testRegion)}},
		Zones:        []observation.Zone{{Name: testZone, Region: testRegion, Availability: observation.AvailabilityUp, ProviderID: provider("zones", testZone)}},
		MachineTypes: machines, APIs: services, Exhaustive: true,
	}
}

func observedMachine(name string, cpus, memoryMiB int64) observation.MachineType {
	return observation.MachineType{
		Name: name, Zone: testZone, GuestCPUs: cpus, MemoryMiB: memoryMiB,
		ProviderID: provider("zones", testZone, "machineTypes", name),
	}
}

func preflightWith(t *testing.T, machines ...observation.MachineType) observation.HarnessPreflight {
	t.Helper()

	return preflightFromSeed(t, preflightSeed(machines))
}

func preflightFromSeed(t *testing.T, seed observation.Seed) observation.HarnessPreflight {
	t.Helper()

	result, err := observation.NewHarnessPreflight(seed)
	if err != nil {
		t.Fatalf("observation.NewHarnessPreflight() unexpected error: %v", err)
	}
	return result
}

func defaultPreflight(t *testing.T) observation.HarnessPreflight {
	t.Helper()

	return preflightWith(t, observedMachine(testMachine, 2, 4096))
}

func provider(parts ...string) string {
	result := "https://www.googleapis.com/compute/v1/projects/" + testProject
	for _, part := range parts {
		result += "/" + part
	}
	return result
}

func mustProduce(t *testing.T, table Table, caps capOverrides, preflight observation.HarnessPreflight) bootstrap.PricingEvidence {
	t.Helper()

	evidence, err := ProduceWithTable(table, harnessConfiguration(t, caps), preflight, testNow)
	if err != nil {
		t.Fatalf("ProduceWithTable() unexpected error: %v", err)
	}
	return evidence
}

func fixtureComponent(basis string) bootstrap.PricingComponentEstimate {
	return bootstrap.PricingComponentEstimate{AmountMicros: 0, SourceIDs: []string{"fixture"}, Basis: basis}
}
