// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"hash/crc32"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func verifiedClaimEnvelope(t *testing.T, plan bootstrap.CompiledPlan) control.BootstrapEnvelopeV2 {
	t.Helper()
	approvedAt := plan.Plan().CreatedAt.Add(time.Second)
	approval, err := control.NewBootstrapApprovalProofV2(
		plan, "op-0123456789abcdef", storageTestAccount, approvedAt, plan.Plan().CreatedAt.Add(30*time.Minute),
	)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := domain.BootstrapLifecycleLocalSealed
	journal := domain.JournalEntry{
		Schema: domain.JournalSchemaV1, OperationID: "op-0123456789abcdef", PlanID: plan.Plan().PlanID,
		ContractHash: plan.ExecutionContract().Digest(), Sequence: 1, Kind: domain.JournalEntryTransition,
		RecordedAt: approvedAt.Add(time.Second), OperationState: domain.OperationDiscover, BootstrapLifecycle: &lifecycle,
	}
	envelope, err := control.NewBootstrapEnvelopeV2(plan, "op-0123456789abcdef", approval, journal, approvedAt.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func verifiedClaimPreflight(t *testing.T, at time.Time) observation.HarnessPreflight {
	t.Helper()
	services := make([]observation.APIService, 0, len(bootstrap.RequiredAPIs()))
	for _, service := range bootstrap.RequiredAPIs() {
		services = append(services, observation.APIService{Name: service, State: observation.APIEnabled})
	}
	preflight, err := observation.NewHarnessPreflight(observation.Seed{
		Account: storageTestAccount, Project: storageTestProject, Region: storageTestRegion, Zone: networkTestZone,
		GcloudVersion: observation.SupportedGcloudVersion, CompletenessPolicy: observation.GcloudCompletenessPolicy,
		ObservedAt: at.Add(-time.Minute), ValidUntil: at.Add(2 * time.Minute), Schemas: observation.RequiredSchemas(),
		Regions: []observation.Region{{Name: storageTestRegion, Availability: observation.AvailabilityUp, ProviderID: "projects/example-project/regions/us-central1"}},
		Zones:   []observation.Zone{{Name: networkTestZone, Region: storageTestRegion, Availability: observation.AvailabilityUp, ProviderID: "projects/example-project/zones/us-central1-a"}},
		MachineTypes: []observation.MachineType{{Name: "e2-medium", Zone: networkTestZone, GuestCPUs: 2, MemoryMiB: 4096,
			ProviderID: "projects/example-project/zones/us-central1-a/machineTypes/e2-medium"}},
		APIs: services, Exhaustive: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return preflight
}

func verifiedClaimForStep(
	t *testing.T,
	plan bootstrap.CompiledPlan,
	envelope control.BootstrapEnvelopeV2,
	stepID string,
	preflight observation.HarnessPreflight,
	observedResources ...[]control.ExpectedObservationV2,
) control.VerifiedPhaseClaim {
	t.Helper()
	var intent bootstrap.StepIntent
	for _, candidate := range plan.Intents() {
		if candidate.StepID == stepID {
			intent = candidate
			break
		}
	}
	if intent.StepID == "" {
		t.Fatalf("missing intent %s", stepID)
	}
	byID := make(map[string]control.ExpectedObservationV2, len(envelope.ExpectedObservations))
	for _, resource := range envelope.ExpectedObservations {
		byID[resource.ResourceID] = resource
	}
	resources := make([]control.ExpectedObservationV2, len(intent.ResourceIDs))
	if len(observedResources) > 1 {
		t.Fatal("at most one observed-resource set is supported")
	}
	if len(observedResources) == 1 {
		resources = append(resources[:0], observedResources[0]...)
	} else {
		for index, id := range intent.ResourceIDs {
			resources[index] = byID[id]
			resources[index].ObservationClass = control.ObservationAbsent
			resources[index].ObservationFingerprint = strings.Repeat("9", 64)
		}
	}
	providerTime := preflight.ObservedAt().Add(-time.Second)
	descriptor := control.ProviderObjectDescriptorV1{Generation: 1, Size: 1, CRC32C: 1, TimeCreated: providerTime}
	authority := control.ClaimAuthorityV1{
		Kind: control.AuthorityLockV2, OwnerRef: "owners/epoch-1.json", Owner: &descriptor,
		OwnerSHA256: strings.Repeat("1", 64), OwnerHeartbeatRef: "heartbeats/0000000001.json",
		OwnerHeartbeat: &descriptor, OwnerHeartbeatSHA256: strings.Repeat("2", 64), OwnerEpoch: 1,
		HolderSessionID: strings.Repeat("3", 32), LockRef: "locks/disposable-test.json", Lock: &descriptor,
		LockSHA256: strings.Repeat("4", 64), AcquisitionID: strings.Repeat("5", 32),
	}
	switch stepID {
	case "k1a-audit-handoff":
		authority = control.ClaimAuthorityV1{Kind: control.AuthorityApproval}
	case "k2-control-bucket", "k2l-bootstrap-lock":
		authority.Kind = control.AuthorityBootstrapOwner
		authority.LockRef, authority.Lock, authority.LockSHA256, authority.AcquisitionID = "", nil, "", ""
	}
	claim := control.BootstrapPhaseClaimV1{
		Schema: control.BootstrapPhaseClaimSchemaV1, Project: envelope.Project, Environment: envelope.Environment,
		WorkflowID: envelope.WorkflowID, OperationID: envelope.OperationID, PlanID: envelope.PlanID,
		PlanV1Hash: envelope.PlanV1Hash, PlanDocumentSHA256: envelope.PlanDocumentSHA256,
		ContractHash: envelope.ContractHash, EnvelopeSHA256: envelope.EnvelopeSHA256,
		EnvelopeBindingSHA256: envelope.EnvelopeBindingSHA256, Phase: intent.Kind, StepID: intent.StepID, Attempt: 1,
		Authority:   authority,
		ApprovalRef: "operations/disposable-test/op-0123456789abcdef/approval.json", Approval: envelope.Approval,
		ExecutingIdentity: intent.ExecutingIdentity, ObservationRevision: preflight.Revision(),
		ObservedAt: preflight.ObservedAt(), ObservationValidUntil: preflight.ValidUntil(), Resources: resources,
		ClaimedAt: preflight.ObservedAt().Add(time.Minute),
	}
	sealed, encoded, err := control.SealBootstrapPhaseClaimV1(claim)
	if err != nil {
		t.Fatal(err)
	}
	name, err := control.BootstrapClaimObjectName(envelope.Environment, envelope.OperationID, stepID, 1)
	if err != nil {
		t.Fatal(err)
	}
	return control.VerifiedPhaseClaim{
		Record: sealed, Bytes: encoded,
		Ref: control.RecordRefV1{
			Name: name.String(),
			Descriptor: control.ProviderObjectDescriptorV1{
				Generation: 7, Size: int64(len(encoded)),
				CRC32C: crc32.Checksum(encoded, crc32.MakeTable(crc32.Castagnoli)), TimeCreated: claim.ClaimedAt,
			},
			RecordSHA256: sealed.RecordSHA256,
		},
	}
}

func TestNetworkApplyVerifiedClaimDerivesEverythingFromSealedEvidence(t *testing.T) {
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	preflight := verifiedClaimPreflight(t, now)
	claim := verifiedClaimForStep(t, plan, envelope, "t1-network", preflight)
	client, fake := testNetworkClient(t, createScript(bootstrap.IntentNetwork)...)
	client.clock = func() time.Time { return now }
	target := NetworkTarget{Account: storageTestAccount, Configuration: validHarnessConfiguration(t), Preflight: preflight}

	result, err := client.ApplyVerifiedClaim(context.Background(), claim, envelope, target)
	if err != nil {
		t.Fatalf("ApplyVerifiedClaim() = %v", err)
	}
	if result.StepID != "t1-network" || len(result.Resources) != 1 || result.Resources[0].Outcome != NetworkResourceCreated {
		t.Fatalf("result = %#v", result)
	}
	before := len(fake.calls)
	tampered := claim
	tampered.Bytes = append([]byte(nil), claim.Bytes...)
	tampered.Bytes[0] = '['
	if _, err := client.ApplyVerifiedClaim(context.Background(), tampered, envelope, target); err == nil {
		t.Fatal("tampered claim was accepted")
	}
	if len(fake.calls) != before {
		t.Fatal("tampered claim reached the provider")
	}
}

func TestIAMApplyVerifiedClaimDerivesEverythingFromSealedEvidence(t *testing.T) {
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	preflight := verifiedClaimPreflight(t, now)
	claim := verifiedClaimForStep(t, plan, envelope, "t5-identities", preflight)
	simulator := newIAMSimulator(t)
	client := testIAMClient(t, simulator)
	client.clock = func() time.Time { return now }
	target := IAMTarget{Account: storageTestAccount, Configuration: validHarnessConfiguration(t)}

	record, err := client.ApplyVerifiedClaim(context.Background(), claim, envelope, target)
	if err != nil {
		t.Fatalf("ApplyVerifiedClaim() = %v", err)
	}
	if record.StepID != "t5-identities" || len(record.ServiceAccounts) != 4 || len(record.Roles) != 2 {
		t.Fatalf("record = %#v", record)
	}
	before := len(simulator.calls)
	tampered := envelope
	tampered.Project = "foreign-project"
	if _, err := client.ApplyVerifiedClaim(context.Background(), claim, tampered, target); err == nil {
		t.Fatal("tampered envelope was accepted")
	}
	if len(simulator.calls) != before {
		t.Fatal("tampered envelope reached the provider")
	}
}
