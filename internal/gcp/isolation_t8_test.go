// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func isolationT8Preflight(t *testing.T, at time.Time, extra ...observation.SubnetRange) observation.HarnessPreflight {
	t.Helper()
	services := make([]observation.APIService, 0, len(bootstrap.RequiredAPIs()))
	for _, service := range bootstrap.RequiredAPIs() {
		services = append(services, observation.APIService{Name: service, State: observation.APIEnabled})
	}
	subnets := []observation.SubnetRange{{
		Name: "ctrldb-test-subnet", Project: storageTestProject, Region: storageTestRegion, CIDR: "10.40.0.0/24",
		ProviderID: "projects/example-project/regions/us-central1/subnetworks/ctrldb-test-subnet",
	}}
	subnets = append(subnets, extra...)
	preflight, err := observation.NewHarnessPreflight(observation.Seed{
		Account: storageTestAccount, Project: storageTestProject, Region: storageTestRegion, Zone: networkTestZone,
		GcloudVersion: observation.SupportedGcloudVersion, CompletenessPolicy: observation.GcloudCompletenessPolicy,
		ObservedAt: at.Add(-time.Minute), ValidUntil: at.Add(2 * time.Minute), Schemas: observation.RequiredSchemas(),
		Regions: []observation.Region{{Name: storageTestRegion, Availability: observation.AvailabilityUp, ProviderID: "projects/example-project/regions/us-central1"}},
		Zones:   []observation.Zone{{Name: networkTestZone, Region: storageTestRegion, Availability: observation.AvailabilityUp, ProviderID: "projects/example-project/zones/us-central1-a"}},
		MachineTypes: []observation.MachineType{{Name: "e2-medium", Zone: networkTestZone, GuestCPUs: 2, MemoryMiB: 4096,
			ProviderID: "projects/example-project/zones/us-central1-a/machineTypes/e2-medium"}},
		SubnetRanges: subnets, APIs: services, Exhaustive: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return preflight
}

type isolationT8Fixture struct {
	client    *RunClient
	fake      *networkFake
	target    config.HarnessConfiguration
	preflight observation.HarnessPreflight
	claim     control.VerifiedPhaseClaim
	envelope  control.BootstrapEnvelopeV2
}

func prepareIsolationT8(t *testing.T, preflight observation.HarnessPreflight, inventory ...networkFakeStep) isolationT8Fixture {
	t.Helper()
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	client, _ := testRunClientWithClock(t, func() time.Time { return now })
	fake := &networkFake{script: inventory}
	client.boundary = fake
	return isolationT8Fixture{
		client: client, fake: fake, target: validHarnessConfiguration(t), preflight: preflight,
		claim: verifiedClaimForStep(t, plan, envelope, "t8-isolation-gate", preflight), envelope: envelope,
	}
}

func emptyIsolationInventory() []networkFakeStep {
	return []networkFakeStep{ok("[]"), ok("[]"), ok("[]"), ok("[]"), ok("[]"), ok("[]")}
}

func TestGlobalIsolationT8ProvesCIDRIngressAndClosedEmptyNamespace(t *testing.T) {
	plan := storageFixturePlan(t)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	fixture := prepareIsolationT8(t, isolationT8Preflight(t, now), emptyIsolationInventory()...)
	evidence, err := fixture.client.verifyGlobalIsolationForT8(context.Background(), fixture.claim, fixture.envelope, fixture.target, fixture.preflight)
	if err != nil {
		t.Fatalf("verifyGlobalIsolationForT8() = %v", err)
	}
	if !runSHA256Pattern.MatchString(evidence.stateRevision) || !evidence.inventory.Exhaustive ||
		len(evidence.inventory.Unsupported) != 0 || !evidence.validUntil.Equal(fixture.preflight.ValidUntil()) {
		t.Fatalf("global T8 evidence = %#v", evidence)
	}
	assertNoCreate(t, fixture.fake.calls)
}

func TestGlobalIsolationT8RejectsOverlapAndUnsupportedNamespaceWithoutMutation(t *testing.T) {
	plan := storageFixturePlan(t)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	overlap := observation.SubnetRange{
		Name: "foreign-overlap", Project: storageTestProject, Region: storageTestRegion, CIDR: "10.40.0.128/25",
		ProviderID: "projects/example-project/regions/us-central1/subnetworks/foreign-overlap",
	}
	fixture := prepareIsolationT8(t, isolationT8Preflight(t, now, overlap))
	if _, err := fixture.client.verifyGlobalIsolationForT8(context.Background(), fixture.claim, fixture.envelope, fixture.target, fixture.preflight); err == nil || len(fixture.fake.calls) != 0 {
		t.Fatalf("overlap error/calls = %v/%d", err, len(fixture.fake.calls))
	}

	inventory := emptyIsolationInventory()
	inventory[3] = ok(`[{"name":"ctrldb-test-snapshot"}]`)
	fixture = prepareIsolationT8(t, isolationT8Preflight(t, now), inventory...)
	if _, err := fixture.client.verifyGlobalIsolationForT8(context.Background(), fixture.claim, fixture.envelope, fixture.target, fixture.preflight); err == nil {
		t.Fatal("unsupported test resource was accepted")
	}
	assertNoCreate(t, fixture.fake.calls)
}

func TestT8NamespaceDistinguishesPermanentAndRunFirewalls(t *testing.T) {
	for _, sample := range []struct {
		name    string
		blocked bool
	}{
		{"ctrldb-test-01234567-iap-ssh", false},
		{"ctrldb-test-01234567-internal", false},
		{"ctrldb-test-iap-ssh", false},
		{"ctrldb-test-run-01234567-iap-ssh", true},
		{"ctrldb-test-short-internal", true},
	} {
		t.Run(sample.name, func(t *testing.T) {
			inventory := cleanup.Inventory{Firewalls: []cleanup.FirewallObservation{{Identity: isolation.ResourceIdentity{Name: sample.name}}}}
			if err := verifyT8CleanNamespace(inventory); (err != nil) != sample.blocked {
				t.Fatal(err)
			}
		})
	}
}
