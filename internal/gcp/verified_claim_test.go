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

func verifiedClaimPreflight(t *testing.T, at time.Time, resources ...observation.Resource) observation.HarnessPreflight {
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
		APIs: services, Resources: resources, Exhaustive: true,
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
	case "k2c-control-create", "k2-control-bucket", "k2l-bootstrap-lock":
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
	if plan.RequiresStepPermissionEvidence() {
		proof := bootstrap.PermissionEvidence{Schema: bootstrap.PermissionEvidenceSchemaV2, Account: envelope.ApprovingHuman, Project: envelope.Project,
			ObservedAt: claim.ObservedAt, ValidUntil: claim.ObservationValidUntil}
		for _, requirement := range intent.ForwardPermissions {
			proof.Grants = append(proof.Grants, bootstrap.PermissionGrant{PermissionRequirement: requirement, Granted: true})
		}
		proof.Revision = revisionOf(t, proof)
		claim.PermissionEvidence = &proof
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
	script := createScript(bootstrap.IntentNetwork)
	for index := range script {
		script[index].stdout = strings.ReplaceAll(script[index].stdout, fixedClock().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	}
	client, fake := testNetworkClient(t, script...)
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
	if record.StepID != "t5-identities" || len(record.ServiceAccounts) != 4 || len(record.Roles) != 5 {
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

func prepareIAMT8(t *testing.T) (bootstrap.CompiledPlan, control.BootstrapEnvelopeV2, observation.HarnessPreflight, control.VerifiedPhaseClaim, IAMTarget, *IAMClient, *iamSimulator) {
	t.Helper()
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	preflight := verifiedClaimPreflight(t, now)
	target := IAMTarget{Account: storageTestAccount, Configuration: validHarnessConfiguration(t)}
	simulator := newIAMSimulator(t)
	client := testIAMClient(t, simulator)
	client.clock = func() time.Time { return now }
	t5Claim := verifiedClaimForStep(t, plan, envelope, "t5-identities", preflight)
	if _, err := client.ApplyVerifiedClaim(context.Background(), t5Claim, envelope, target); err != nil {
		t.Fatalf("seed T5 state: %v", err)
	}
	desired, err := IAMDesiredIdentities(target.Configuration, target.Account)
	if err != nil {
		t.Fatal(err)
	}
	probes, err := IAMExpectedProbes(desired.Principals, target.Configuration, preflight, "t8-isolation-gate")
	if err != nil {
		t.Fatal(err)
	}
	seedOracle(simulator, probes)
	simulator.calls = nil
	simulator.mutations = 0
	claim := verifiedClaimForStep(t, plan, envelope, "t8-isolation-gate", preflight)
	return plan, envelope, preflight, claim, target, client, simulator
}

func TestIAMT8ReobservesExactIdentityStateAndPermissionMatrixWithoutMutation(t *testing.T) {
	_, envelope, preflight, claim, target, client, simulator := prepareIAMT8(t)
	// The project is shared: unrelated human access is not harness IAM drift.
	projectPolicy := simulator.policy("project")
	projectPolicy.bindings = append(projectPolicy.bindings, iamPolicyBindingDocument{
		Role: "roles/owner", Members: []string{"user:" + target.Account},
	})
	simulator.bumpPolicy("project", projectPolicy.bindings)
	evidence, err := client.verifyIdentitiesForT8(context.Background(), claim, envelope, target, preflight)
	if err != nil {
		t.Fatalf("verifyIdentitiesForT8() = %v", err)
	}
	if !iamSHA256Pattern.MatchString(evidence.stateRevision) || len(evidence.accounts) != 4 || len(evidence.roles) != 5 ||
		evidence.permissions.Revision == "" || evidence.observedAt != client.clock() ||
		!evidence.validUntil.Equal(preflight.ValidUntil()) || simulator.mutations != 0 {
		t.Fatalf("T8 IAM evidence/mutations = %#v/%d", evidence, simulator.mutations)
	}
	for _, call := range simulator.calls {
		for _, forbidden := range []string{" create ", " update ", " set-iam-policy ", " delete "} {
			if strings.Contains(" "+call+" ", forbidden) {
				t.Fatalf("T8 issued mutation-shaped call %q", call)
			}
		}
	}
}

func TestIAMT8RejectsExtraOrDriftedGovernedStateWithoutMutation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*testing.T, IAMTarget, *iamSimulator)
	}{
		{name: "extra project role on test identity", mutate: func(t *testing.T, target IAMTarget, simulator *iamSimulator) {
			desired, _ := IAMDesiredIdentities(target.Configuration, target.Account)
			policy := simulator.policy("project")
			policy.bindings = append(policy.bindings, iamPolicyBindingDocument{Role: "roles/viewer", Members: []string{desired.Principals.TestOperator.Member}})
			simulator.bumpPolicy("project", policy.bindings)
		}},
		{name: "foreign member on custom test role", mutate: func(t *testing.T, target IAMTarget, simulator *iamSimulator) {
			policy := simulator.policy("project")
			for index := range policy.bindings {
				if policy.bindings[index].Role == IAMCustomRoleName(testProject, IAMTestOperatorRoleID) {
					policy.bindings[index].Members = append(policy.bindings[index].Members, "user:intruder@example.invalid")
					break
				}
			}
			simulator.bumpPolicy("project", policy.bindings)
		}},
		{name: "extra service account policy binding", mutate: func(t *testing.T, target IAMTarget, simulator *iamSimulator) {
			desired, _ := IAMDesiredIdentities(target.Configuration, target.Account)
			account := desired.Principals.TestOperator.Email
			policy := simulator.policy(account)
			policy.bindings = append(policy.bindings, iamPolicyBindingDocument{Role: "roles/viewer", Members: []string{"user:intruder@example.invalid"}})
			simulator.bumpPolicy(account, policy.bindings)
		}},
		{name: "user managed key", mutate: func(t *testing.T, target IAMTarget, simulator *iamSimulator) {
			desired, _ := IAMDesiredIdentities(target.Configuration, target.Account)
			simulator.keys[desired.Principals.TestOperator.Email] = 1
		}},
		{name: "role definition drift", mutate: func(t *testing.T, _ IAMTarget, simulator *iamSimulator) {
			role := simulator.roles[IAMTestOperatorRoleID]
			role.document.Title = "drifted"
			simulator.roles[IAMTestOperatorRoleID] = role
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, envelope, preflight, claim, target, client, simulator := prepareIAMT8(t)
			test.mutate(t, target, simulator)
			simulator.calls = nil
			if _, err := client.verifyIdentitiesForT8(context.Background(), claim, envelope, target, preflight); err == nil || simulator.mutations != 0 {
				t.Fatalf("drift error/mutations = %v/%d", err, simulator.mutations)
			}
		})
	}
}

func TestIAMT8RejectsUnverifiedClaimBeforeProviderReads(t *testing.T) {
	_, envelope, preflight, claim, target, client, simulator := prepareIAMT8(t)
	claim.Bytes = append([]byte(nil), claim.Bytes...)
	claim.Bytes[0] = '['
	simulator.calls = nil
	if _, err := client.verifyIdentitiesForT8(context.Background(), claim, envelope, target, preflight); err == nil || len(simulator.calls) != 0 || simulator.mutations != 0 {
		t.Fatalf("unverified claim error/calls/mutations = %v/%d/%d", err, len(simulator.calls), simulator.mutations)
	}
}
