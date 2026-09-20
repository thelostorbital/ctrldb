// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func bootstrapStorageLifecycleFixture(
	t *testing.T,
) (bootstrap.CompiledPlan, *BootstrapStorageLifecyclePort, *gcloudStorageFake, *lifecycleDelegate, *time.Time) {
	t.Helper()
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	current := &now
	storage, fake := testStorageClient(t)
	storage.clock = func() time.Time { return *current }
	foundation, err := NewBootstrapStorageMutationPort(BootstrapStorageMutationPortOptions{
		Envelope: envelope, Configuration: validHarnessConfiguration(t), Storage: storage,
	})
	if err != nil {
		t.Fatal(err)
	}
	preflight := verifiedClaimPreflight(t, now)
	k1aClaim := verifiedClaimForStep(t, plan, envelope, "k1a-audit-handoff", preflight)
	k1aSession, err := storage.AuthorizeVerifiedClaim(k1aClaim, envelope, foundation.target)
	if err != nil {
		t.Fatal(err)
	}
	if err := k1aSession.CreateAuditBucket(context.Background(), foundation.auditIdentity()); err != nil {
		t.Fatal(err)
	}
	if _, err := foundation.ExecuteK1aAfterBucket(context.Background(), k1aClaim, bootstrapK1aRefs(t, envelope, now)); err != nil {
		t.Fatal(err)
	}
	k2Claim := verifiedClaimForStep(t, plan, envelope, "k2-control-bucket", preflight)
	if _, err := foundation.ExecuteK2(context.Background(), k2Claim, control.K2Request{}); err != nil {
		t.Fatal(err)
	}
	controlStore := control.NewMemoryControlStoreWithClock(func() time.Time { return *current })
	lockStore, err := control.NewEnvironmentLockStore(controlStore, envelope.Environment)
	if err != nil {
		t.Fatal(err)
	}
	holder := control.BootstrapHolderV1{
		Account: storageTestAccount, WorkstationID: "ws-33333333333333333333333333333333",
		Hostname: "worker.example.invalid", PID: 4242, SessionID: "11111111111111111111111111111111",
	}
	lockRecord, err := control.NewHeldLockRecordV2(
		envelope, holder, "22222222222222222222222222222222", now, plan.Binding().ValidUntil, "v0.0.0-test",
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockStore.CreateHeld(context.Background(), lockRecord); err != nil {
		t.Fatal(err)
	}
	read, _ := testReadClient(t, "bootstrap-buckets", 5*time.Second)
	read.clock = func() time.Time { return *current }
	read.evidenceTTL = 2 * time.Minute
	delegate := &lifecycleDelegate{}
	port, err := NewBootstrapStorageLifecyclePort(BootstrapStorageLifecyclePortOptions{
		Envelope: envelope, Configuration: validHarnessConfiguration(t), Read: read, Storage: storage, ControlStore: controlStore,
		Delegate: delegate, Clock: func() time.Time { return *current },
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan, port, fake, delegate, current
}

func TestBootstrapStorageLifecycleLocksRetentionAndReplays(t *testing.T) {
	plan, port, fake, delegate, _ := bootstrapStorageLifecycleFixture(t)
	expected := intentExpectedObservations(t, port.envelope, "k1b-audit-retention-lock")
	_, _, _, observed, err := port.ObserveIntent(context.Background(), "k1b-audit-retention-lock", expected)
	if err != nil {
		t.Fatalf("ObserveIntent() = %v", err)
	}
	if len(observed) != 2 || observed[0].ObservationClass != control.ObservationPartial ||
		observed[1].ObservationClass != control.ObservationPartial {
		t.Fatalf("observed = %#v", observed)
	}
	preflight := port.observations["k1b-audit-retention-lock"].preflight
	claim := verifiedClaimForStep(t, plan, port.envelope, "k1b-audit-retention-lock", preflight, observed)
	result, err := port.ExecuteClaimedStep(context.Background(), claim)
	if err != nil {
		t.Fatalf("ExecuteClaimedStep() = %v", err)
	}
	if len(result.Resources) != 2 || result.Resources[0].Outcome != control.ResultDesired || len(delegate.executedSteps) != 0 {
		t.Fatalf("result = %#v; delegate = %v", result, delegate.executedSteps)
	}
	locked, _ := fake.buckets[storageTestAudit].state["retention_policy_is_locked"].(bool)
	if !locked {
		t.Fatal("audit retention was not locked")
	}
	retentionCalls := 0
	for _, args := range fake.calls {
		if isSDKRetentionRequest(args) {
			if _, err := parseSDKRetentionTarget(args); err != nil {
				t.Fatalf("rendered retention call cannot reach SDK bridge: %v", err)
			}
			retentionCalls++
		}
	}
	if retentionCalls != 2 {
		t.Fatal("configuration and lock were not separate SDK calls")
	}
	locksBefore := countStorageFlag(fake.calls, "--lock-retention-period")
	if _, err := port.ExecuteClaimedStep(context.Background(), claim); err != nil {
		t.Fatalf("replayed ExecuteClaimedStep() = %v", err)
	}
	if countStorageFlag(fake.calls, "--lock-retention-period") != locksBefore {
		t.Fatal("retention lock was repeated on replay")
	}
}

func TestBootstrapStorageLifecycleConvergesK3BindingsWithoutDuplicates(t *testing.T) {
	plan, port, fake, delegate, _ := bootstrapStorageLifecycleFixture(t)
	expected := intentExpectedObservations(t, port.envelope, "k3-bucket-iam")
	_, _, _, observed, err := port.ObserveIntent(context.Background(), "k3-bucket-iam", expected)
	if err != nil {
		t.Fatalf("ObserveIntent() = %v", err)
	}
	preflight := port.observations["k3-bucket-iam"].preflight
	claim := verifiedClaimForStep(t, plan, port.envelope, "k3-bucket-iam", preflight, observed)
	result, err := port.ExecuteClaimedStep(context.Background(), claim)
	if err != nil {
		t.Fatalf("ExecuteClaimedStep() = %v", err)
	}
	if len(result.Resources) != 3 || len(fake.buckets[storageTestAudit].bindings) != 5 ||
		len(fake.buckets[storageTestControl].bindings) != 3 || len(delegate.executedSteps) != 0 {
		t.Fatalf("result=%#v audit=%d control=%d delegate=%v", result,
			len(fake.buckets[storageTestAudit].bindings), len(fake.buckets[storageTestControl].bindings), delegate.executedSteps)
	}
	addsBefore := countStorageCommand(fake.calls, "storage", "buckets", "add-iam-policy-binding")
	if _, err := port.ExecuteClaimedStep(context.Background(), claim); err != nil {
		t.Fatalf("replayed ExecuteClaimedStep() = %v", err)
	}
	if countStorageCommand(fake.calls, "storage", "buckets", "add-iam-policy-binding") != addsBefore {
		t.Fatal("K3 replay added duplicate bindings")
	}
}

func TestBootstrapStorageLifecycleConvergesT6ControlPrefixBindingsWithoutDuplicates(t *testing.T) {
	plan, port, fake, delegate, _ := bootstrapStorageLifecycleFixture(t)
	expected := intentExpectedObservations(t, port.envelope, "t6-control-prefix")
	_, _, _, observed, err := port.ObserveIntent(context.Background(), "t6-control-prefix", expected)
	if err != nil {
		t.Fatalf("ObserveIntent() = %v", err)
	}
	preflight := port.observations["t6-control-prefix"].preflight
	claim := verifiedClaimForStep(t, plan, port.envelope, "t6-control-prefix", preflight, observed)
	result, err := port.ExecuteClaimedStep(context.Background(), claim)
	if err != nil {
		t.Fatalf("ExecuteClaimedStep() = %v", err)
	}
	if len(result.Resources) != 1 || len(fake.buckets[storageTestAudit].bindings) != 0 ||
		len(fake.buckets[storageTestControl].bindings) != 2 || len(delegate.executedSteps) != 0 {
		t.Fatalf("result=%#v audit=%d control=%d delegate=%v", result,
			len(fake.buckets[storageTestAudit].bindings), len(fake.buckets[storageTestControl].bindings), delegate.executedSteps)
	}
	addsBefore := countStorageCommand(fake.calls, "storage", "buckets", "add-iam-policy-binding")
	if _, err := port.ExecuteClaimedStep(context.Background(), claim); err != nil {
		t.Fatalf("replayed ExecuteClaimedStep() = %v", err)
	}
	if countStorageCommand(fake.calls, "storage", "buckets", "add-iam-policy-binding") != addsBefore {
		t.Fatal("T6 replay added duplicate bindings")
	}
}

func TestBootstrapStorageLifecycleRejectsBroadT6IdentityGrantBeforeMutation(t *testing.T) {
	plan, port, fake, _, _ := bootstrapStorageLifecycleFixture(t)
	fake.buckets[storageTestControl].bindings = []control.BucketBinding{{
		Bucket: storageTestControl, Role: control.RoleObjectUser,
		Member: "serviceAccount:" + port.configuration.OperatorPrincipal(),
	}}
	expected := intentExpectedObservations(t, port.envelope, "t6-control-prefix")
	_, _, _, observed, err := port.ObserveIntent(context.Background(), "t6-control-prefix", expected)
	if err != nil {
		t.Fatal(err)
	}
	preflight := port.observations["t6-control-prefix"].preflight
	claim := verifiedClaimForStep(t, plan, port.envelope, "t6-control-prefix", preflight, observed)
	addsBefore := countStorageCommand(fake.calls, "storage", "buckets", "add-iam-policy-binding")
	if _, err := port.ExecuteClaimedStep(context.Background(), claim); err == nil {
		t.Fatal("broad control-bucket identity grant was accepted")
	}
	if countStorageCommand(fake.calls, "storage", "buckets", "add-iam-policy-binding") != addsBefore {
		t.Fatal("T6 mutated after observing a broad identity grant")
	}
}

func TestBootstrapStorageLifecycleRejectsStaleObservationBeforeProvider(t *testing.T) {
	plan, port, fake, _, now := bootstrapStorageLifecycleFixture(t)
	expected := intentExpectedObservations(t, port.envelope, "k3-bucket-iam")
	_, _, _, observed, err := port.ObserveIntent(context.Background(), "k3-bucket-iam", expected)
	if err != nil {
		t.Fatal(err)
	}
	preflight := port.observations["k3-bucket-iam"].preflight
	claim := verifiedClaimForStep(t, plan, port.envelope, "k3-bucket-iam", preflight, observed)
	before := len(fake.calls)
	*now = preflight.ValidUntil()
	if _, err := port.ExecuteClaimedStep(context.Background(), claim); err == nil {
		t.Fatal("stale observation was accepted")
	}
	if len(fake.calls) != before {
		t.Fatalf("stale observation reached provider: before=%d after=%d", before, len(fake.calls))
	}
}

func TestBootstrapStorageLifecycleDelegatesOtherSteps(t *testing.T) {
	_, port, fake, delegate, _ := bootstrapStorageLifecycleFixture(t)
	expected := intentExpectedObservations(t, port.envelope, "t7-nightly-wipe")
	before := len(fake.calls)
	if _, _, _, _, err := port.ObserveIntent(context.Background(), "t7-nightly-wipe", expected); err != nil {
		t.Fatal(err)
	}
	claim := control.VerifiedPhaseClaim{Record: control.BootstrapPhaseClaimV1{StepID: "t7-nightly-wipe"}}
	if _, err := port.ExecuteClaimedStep(context.Background(), claim); err != nil {
		t.Fatal(err)
	}
	if len(delegate.observedSteps) != 1 || len(delegate.executedSteps) != 1 || len(fake.calls) != before {
		t.Fatalf("observed=%v executed=%v provider before=%d after=%d", delegate.observedSteps, delegate.executedSteps, before, len(fake.calls))
	}
}

func countStorageFlag(calls [][]string, wanted string) int {
	count := 0
	for _, call := range calls {
		for _, argument := range call {
			if argument == wanted {
				count++
			}
		}
	}
	return count
}

func TestBootstrapStorageLifecycleObservesEarlyControlSteps(t *testing.T) {
	_, port, _, delegate, _ := bootstrapStorageLifecycleFixture(t)
	for _, step := range []string{"k2-control-bucket", "k2l-bootstrap-lock"} {
		expected := intentExpectedObservations(t, port.envelope, step)
		_, _, _, observed, err := port.ObserveIntent(context.Background(), step, expected)
		if err != nil {
			t.Fatal(err)
		}
		if len(observed) != 1 || observed[0].ObservationClass != control.ObservationPartial {
			t.Fatalf("%s observation: %#v", step, observed)
		}
		if _, ok := port.observations[step]; !ok {
			t.Fatal("provider observation was delegated")
		}
	}
	if len(delegate.observedSteps) != 0 {
		t.Fatal("early storage observation delegated")
	}
}

func TestStagedControlCreationObservesAbsentBucketThroughProvider(t *testing.T) {
	plan := storagePermissionFixturePlan(t, true)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	read, _ := testReadClient(t, "empty-buckets", 30*time.Second)
	read.clock = func() time.Time { return now }
	storage, _ := testStorageClient(t)
	delegate := &lifecycleDelegate{}
	port, err := NewBootstrapStorageLifecyclePort(BootstrapStorageLifecyclePortOptions{
		Envelope: envelope, Configuration: validHarnessConfiguration(t), Read: read, Storage: storage,
		ControlStore: control.NewMemoryControlStoreWithClock(func() time.Time { return now }), Delegate: delegate, Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	step := "k2c-control-create"
	expected := intentExpectedObservations(t, envelope, step)
	_, _, _, observed, err := port.ObserveIntent(context.Background(), step, expected)
	if err != nil {
		t.Fatal(err)
	}
	if len(observed) != 1 || observed[0].ObservationClass != control.ObservationAbsent || len(delegate.observedSteps) != 0 {
		t.Fatalf("creation observation: %#v", observed)
	}
}

func TestBootstrapStorageLifecycleObservesCleanAdoptionWithoutDelegation(t *testing.T) {
	_, port, _, delegate, _ := bootstrapStorageLifecycleFixture(t)
	step := "k2h-lock-adoption"
	expected := intentExpectedObservations(t, port.envelope, step)
	_, _, _, observed, err := port.ObserveIntent(context.Background(), step, expected)
	if err != nil {
		t.Fatal(err)
	}
	if len(observed) != 3 || len(delegate.observedSteps) != 0 {
		t.Fatalf("adoption observation: %#v", observed)
	}
	for _, resource := range observed {
		want := control.ObservationAbsent
		if resource.ResourceID == "environment-lock" {
			want = control.ObservationPartial
		}
		if resource.ObservationClass != want {
			t.Fatalf("%s: %s", resource.ResourceID, resource.ObservationClass)
		}
	}
	name := control.HarnessStateObjectName()
	if _, err := port.controlStore.Create(context.Background(), name, []byte("prior incomplete state")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := port.ObserveIntent(context.Background(), step, expected); err == nil {
		t.Fatal("existing pending state admitted as clean adoption")
	}
}

func TestAuditRetentionRefusesReplacementBeforeIrreversibleLock(t *testing.T) {
	for _, point := range []string{"after discovery", "after retention configuration"} {
		t.Run(point, func(t *testing.T) {
			plan, port, fake, _, _ := bootstrapStorageLifecycleFixture(t)
			step := "k1b-audit-retention-lock"
			expected := intentExpectedObservations(t, port.envelope, step)
			_, _, _, observed, err := port.ObserveIntent(context.Background(), step, expected)
			if err != nil {
				t.Fatal(err)
			}
			claim := verifiedClaimForStep(t, plan, port.envelope, step, port.observations[step].preflight, observed)
			if point == "after discovery" {
				fake.buckets[storageTestAudit].state["generation"] = int64(1700000000000000002)
			} else {
				port.storage.boundary = auditConfigurationReplacementRunner{provider: fake, trigger: "--retention-period="}
			}
			before := countStorageFlag(fake.calls, "--lock-retention-period")
			updates := countStorageCommand(fake.calls, "storage", "buckets", "update")
			if _, err := port.ExecuteClaimedStep(context.Background(), claim); err == nil {
				t.Fatal("replacement reached retention lock")
			}
			if countStorageFlag(fake.calls, "--lock-retention-period") != before {
				t.Fatal("irreversible lock issued on replacement")
			}
			if point == "after discovery" && countStorageCommand(fake.calls, "storage", "buckets", "update") != updates {
				t.Fatal("stale discovery authorized mutation")
			}
		})
	}
}
