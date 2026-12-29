// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func exactPendingT8State(t *testing.T, plan bootstrap.CompiledPlan, envelope control.BootstrapEnvelopeV2) isolation.HarnessStateV1 {
	return pendingT8State(t, plan, envelope, nil)
}

func pendingT8State(
	t *testing.T,
	plan bootstrap.CompiledPlan,
	envelope control.BootstrapEnvelopeV2,
	mutate func(*isolation.HarnessStateSeed),
) isolation.HarnessStateV1 {
	t.Helper()
	fingerprints, err := bootstrap.HarnessFingerprints(plan)
	if err != nil {
		t.Fatal(err)
	}
	var bootstrapSteps, rollbackSteps []string
	for _, intent := range plan.Intents() {
		bootstrapSteps = append(bootstrapSteps, intent.StepID)
	}
	for _, step := range plan.Plan().Steps {
		if step.FailureBehavior == domain.FailureRollback {
			rollbackSteps = append(rollbackSteps, step.ID)
		}
	}
	slices.Sort(bootstrapSteps)
	slices.Sort(rollbackSteps)
	seed := isolation.HarnessStateSeed{
		ProjectID: envelope.Project, Environment: envelope.Environment, EnvironmentClass: "disposable",
		ManifestHash: plan.Binding().ManifestHash, ApprovedPlan: isolation.PlanIdentity{ID: envelope.PlanID, Hash: envelope.PlanV1Hash},
		OperationID: envelope.OperationID, BootstrapEnvelopeHash: envelope.EnvelopeSHA256, ControlRecordGeneration: 3,
		Resources: fingerprints, CleanupCapabilities: plan.CleanupCapabilities(),
		BootstrapSteps: bootstrapSteps, RollbackSteps: rollbackSteps,
		ApprovedAt: envelope.Approval.ApprovedAt, ApprovalValidUntil: envelope.Approval.ValidUntil,
	}
	if mutate != nil {
		mutate(&seed)
	}
	state, err := isolation.NewPendingHarnessStateV1(seed)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestBootstrapT8CompositionBindsEveryComponentAndPendingHarness(t *testing.T) {
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	preflight := verifiedClaimPreflight(t, now)
	state := exactPendingT8State(t, plan, envelope)
	port := &BootstrapT8LifecyclePort{envelope: envelope, clock: func() time.Time { return now }}
	if !port.matchesPendingHarness(state) {
		t.Fatal("exact pending harness was rejected")
	}
	drifted := pendingT8State(t, plan, envelope, func(seed *isolation.HarnessStateSeed) {
		seed.BootstrapSteps = append([]string(nil), seed.BootstrapSteps[1:]...)
	})
	if port.matchesPendingHarness(drifted) {
		t.Fatal("pending harness with incomplete bootstrap history was accepted")
	}
	digest := strings.Repeat("a", 64)
	evidence, revision, err := port.composeEvidence(
		preflight,
		networkT8Evidence{stateRevision: digest, observedAt: now, validUntil: preflight.ValidUntil()},
		iamT8IdentityEvidence{stateRevision: digest, observedAt: now, validUntil: preflight.ValidUntil(), permissions: IAMPermissionMatrix{Revision: digest}},
		storageT8Evidence{stateRevision: digest, observedAt: now, validUntil: preflight.ValidUntil()},
		runT8Evidence{stateRevision: digest, observedAt: now, validUntil: preflight.ValidUntil()},
		isolationT8Evidence{stateRevision: digest, observedAt: now, validUntil: now.Add(time.Minute)},
		state.IntegritySHA256(), digest,
	)
	if err != nil || evidence.Revision != revision || !evidence.ValidUntil.Equal(now.Add(time.Minute)) || evidence.ObservedAt != now {
		t.Fatalf("composeEvidence() = %#v, %q, %v", evidence, revision, err)
	}
	if _, _, err := port.composeEvidence(
		preflight, networkT8Evidence{}, iamT8IdentityEvidence{}, storageT8Evidence{}, runT8Evidence{}, isolationT8Evidence{}, state.IntegritySHA256(), digest,
	); err == nil {
		t.Fatal("missing component revisions were accepted")
	}
}

func TestBootstrapT8ControlProofAcceptsAdvancedSameLineageHeartbeat(t *testing.T) {
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	store := control.NewMemoryControlStoreWithClock(func() time.Time { return now.Add(-time.Second) })
	if _, err := control.SeedControlStoreV2(context.Background(), store, envelope, now.Add(-30*time.Second)); err != nil {
		t.Fatal(err)
	}
	holder := control.BootstrapHolderV1{
		Account: storageTestAccount, WorkstationID: "ws-" + strings.Repeat("1", 32),
		Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("2", 32),
	}
	acquisitionID := strings.Repeat("3", 32)
	lock, err := control.NewHeldLockRecordV2(envelope, holder, acquisitionID, now.Add(-time.Minute), envelope.Approval.ValidUntil, "v0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	sealed, encoded, err := control.SealLockRecordV2(lock)
	if err != nil {
		t.Fatal(err)
	}
	lockName, _ := control.LockObjectName(envelope.Environment)
	descriptor, err := store.Create(context.Background(), lockName, encoded)
	if err != nil {
		t.Fatal(err)
	}
	preflight := verifiedClaimPreflight(t, now)
	claim := verifiedClaimForStep(t, plan, envelope, "t8-isolation-gate", preflight)
	providerDescriptor := control.ProviderDescriptor(descriptor)
	claim.Record.Authority.LockRef = lockName.String()
	claim.Record.Authority.Lock = &providerDescriptor
	claim.Record.Authority.LockSHA256 = sealed.RecordSHA256
	claim.Record.Authority.AcquisitionID = acquisitionID
	claim.Record.Authority.HolderSessionID = holder.SessionID
	claim = resealWipeClaim(t, claim)
	port := &BootstrapT8LifecyclePort{envelope: envelope, controlStore: store, clock: func() time.Time { return now }}
	if revision, err := port.verifyControlState(context.Background(), claim); err != nil || !iamSHA256Pattern.MatchString(revision) {
		t.Fatalf("initial control proof = %q, %v", revision, err)
	}
	renewed, err := control.RenewLockRecordV2(sealed, now, "v0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	_, renewedBytes, _ := control.SealLockRecordV2(renewed)
	if _, err := store.CompareAndSwap(context.Background(), lockName, descriptor.Generation, renewedBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := port.verifyControlState(context.Background(), claim); err != nil {
		t.Fatalf("advanced same-lineage heartbeat was rejected: %v", err)
	}
}
