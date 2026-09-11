// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"hash/crc32"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
	"github.com/thelostorbital/ctrldb/internal/redact"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

type wipeLifecycleRunFake struct {
	mutex            sync.Mutex
	storage          *gcloudStorageFake
	jobSpec          RunJobSpec
	schedulerSpec    SchedulerJobSpec
	firstRecord      cleanup.WipeRecordV1
	jobPresent       bool
	schedulerPresent bool
	calls            []string
}

func (fake *wipeLifecycleRunFake) Run(_ context.Context, request runner.Request) (runner.Result, error) {
	fake.mutex.Lock()
	defer fake.mutex.Unlock()
	line := strings.Join(request.Arguments, " ")
	fake.calls = append(fake.calls, line)
	output := `{}`
	switch {
	case strings.HasPrefix(line, "run jobs list "):
		output = `[]`
		if fake.jobPresent {
			output = jobIdentityJSON(runTestJobUID)
		}
	case strings.HasPrefix(line, "run jobs describe "):
		output = jobJSON(fake.jobSpec.ImageDigest, fake.jobSpec.Args, 1, 1)
	case strings.HasPrefix(line, "run jobs create "):
		fake.jobPresent = true
	case strings.HasPrefix(line, "run jobs execute "):
		encoded, err := fake.firstRecord.CanonicalJSON()
		if err != nil {
			return runner.Result{}, err
		}
		fake.storage.mutex.Lock()
		fake.storage.generation++
		fake.storage.buckets[storageTestControl].objects[planObjectName(fake.firstRecord)] = fakeStoredObject{
			generation: fake.storage.generation, content: encoded,
		}
		fake.storage.mutex.Unlock()
		output = `{"metadata":{"name":"ctrldb-test-wipe-abcde","uid":"01234567-89ab-cdef-0123-456789abcdef","generation":1},"spec":{"taskCount":1,"parallelism":1},"status":{"observedGeneration":1,"runningCount":0,"succeededCount":1,"failedCount":0,"cancelledCount":0,"retriedCount":0,"startTime":"2026-09-09T20:00:00Z","completionTime":"2026-09-09T20:00:30Z","conditions":[{"type":"Completed","status":"True"}]}}`
	case strings.HasPrefix(line, "scheduler jobs list "):
		output = `[]`
		if fake.schedulerPresent {
			output = schedulerIdentityJSON()
		}
	case strings.HasPrefix(line, "scheduler jobs describe "):
		output = schedulerJSON(fake.schedulerSpec.TargetURI(storageTestProject), schedulerOAuth)
	case strings.HasPrefix(line, "scheduler jobs create http "):
		fake.schedulerPresent = true
	default:
		return runner.Result{}, bootstrapWipeLifecycleError("unexpected fake command")
	}
	return runner.Result{Stdout: []byte(output), Stderr: redact.Sanitize("")}, nil
}

func TestBootstrapWipeLifecycleCreatesRunsVerifiesThenSchedules(t *testing.T) {
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	configuration := validHarnessConfiguration(t)
	desired := plan.DesiredState()
	jobSpec, err := RunJobSpecFromDesired(desired)
	if err != nil {
		t.Fatal(err)
	}
	schedulerSpec, err := SchedulerJobSpecFromDesired(desired)
	if err != nil {
		t.Fatal(err)
	}
	state := wipePendingState(t, envelope, plan)
	stateBytes, _ := state.CanonicalJSON()
	storageClient, storageFake := testStorageClient(t)
	storageClient.clock = func() time.Time { return now }
	storageFake.buckets[storageTestControl] = &fakeBucket{project: storageTestProject, state: map[string]any{"name": storageTestControl}, objects: map[string]fakeStoredObject{
		wipeHarnessStateName: {generation: 3, content: stateBytes},
	}}
	firstPlan, err := cleanup.Plan(cleanup.PlanInput{
		Policy: cleanup.WipePolicy{ProjectID: storageTestProject, MaxLifetime: time.Duration(desired.WipeMaxLifetimeSeconds) * time.Second},
		State:  state, Inventory: cleanup.Inventory{ProjectID: storageTestProject, Revision: strings.Repeat("8", 64),
			ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Minute), Exhaustive: true,
			Instances: []cleanup.InstanceObservation{}, Disks: []cleanup.DiskObservation{}, Firewalls: []cleanup.FirewallObservation{}, Unsupported: []cleanup.UnsupportedObservation{}},
		LifetimeRecords: []cleanup.LifetimeRecord{}, History: cleanup.History{}, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	firstRecord, _ := firstPlan.Record()
	runClient, _ := testRunClientWithClock(t, func() time.Time { return now })
	runFake := &wipeLifecycleRunFake{storage: storageFake, jobSpec: jobSpec, schedulerSpec: schedulerSpec, firstRecord: firstRecord}
	runClient.boundary = runFake
	delegate := &lifecycleDelegate{}
	port, err := NewBootstrapWipeLifecyclePort(BootstrapWipeLifecyclePortOptions{
		Envelope: envelope, Configuration: configuration, Run: runClient, Storage: storageClient, Delegate: delegate, Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	expected := intentExpectedObservations(t, envelope, "t7-nightly-wipe")
	revision, observedAt, validUntil, observed, err := port.ObserveIntent(context.Background(), "t7-nightly-wipe", expected)
	if err != nil || observed[0].ObservationClass != control.ObservationAbsent || observed[1].ObservationClass != control.ObservationAbsent {
		t.Fatalf("ObserveIntent() = %q, %#v, %v", revision, observed, err)
	}
	preflight := verifiedClaimPreflight(t, now)
	claim := verifiedClaimForStep(t, plan, envelope, "t7-nightly-wipe", preflight, observed)
	claim.Record.ObservationRevision, claim.Record.ObservedAt, claim.Record.ObservationValidUntil = revision, observedAt, validUntil
	claim = resealWipeClaim(t, claim)
	result, err := port.ExecuteClaimedStep(context.Background(), claim)
	if err != nil || len(result.Resources) != 2 || result.Resources[0].Outcome != control.ResultCreated || result.Resources[1].Outcome != control.ResultCreated {
		t.Fatalf("ExecuteClaimedStep() = %#v, %v", result, err)
	}
	joined := strings.Join(runFake.calls, "\n")
	executeAt, schedulerAt := strings.Index(joined, "run jobs execute"), strings.Index(joined, "scheduler jobs create http")
	if executeAt < 0 || schedulerAt < 0 || executeAt >= schedulerAt || !strings.Contains(joined, " --wait ") {
		t.Fatalf("T7 call order = %s", joined)
	}

	revision, observedAt, validUntil, observed, err = port.ObserveIntent(context.Background(), "t7-nightly-wipe", expected)
	if err != nil || observed[0].ObservationClass != control.ObservationDesired || observed[1].ObservationClass != control.ObservationDesired {
		t.Fatalf("replay ObserveIntent() = %q, %#v, %v", revision, observed, err)
	}
	claim = verifiedClaimForStep(t, plan, envelope, "t7-nightly-wipe", preflight, observed)
	claim.Record.ObservationRevision, claim.Record.ObservedAt, claim.Record.ObservationValidUntil = revision, observedAt, validUntil
	claim = resealWipeClaim(t, claim)
	beforeReplay := len(runFake.calls)
	if _, err := port.ExecuteClaimedStep(context.Background(), claim); !errors.Is(err, ErrBootstrapWipeLifecycleRejected) {
		t.Fatalf("replayed ExecuteClaimedStep() error = %v", err)
	}
	for _, call := range runFake.calls[beforeReplay:] {
		if strings.Contains(call, " create ") || strings.Contains(call, " execute ") {
			t.Fatalf("create-only replay mutated provider: %q", call)
		}
	}
}

func wipePendingState(t *testing.T, envelope control.BootstrapEnvelopeV2, plan bootstrap.CompiledPlan) isolation.HarnessStateV1 {
	t.Helper()
	state, err := isolation.NewPendingHarnessStateV1(isolation.HarnessStateSeed{
		ProjectID: envelope.Project, Environment: envelope.Environment, EnvironmentClass: "disposable",
		ManifestHash: plan.Binding().ManifestHash, ApprovedPlan: isolation.PlanIdentity{ID: envelope.PlanID, Hash: envelope.PlanV1Hash},
		OperationID: envelope.OperationID, BootstrapEnvelopeHash: envelope.EnvelopeSHA256, ControlRecordGeneration: 3,
		Resources: isolation.HarnessResourceFingerprints{
			Network: strings.Repeat("1", 64), RoleBindings: strings.Repeat("2", 64), ServiceAccounts: strings.Repeat("3", 64),
			WipeJob: strings.Repeat("4", 64), Scheduler: strings.Repeat("5", 64), Image: strings.Repeat("6", 64),
		}, CleanupCapabilities: plan.CleanupCapabilities(), BootstrapSteps: []string{"t7-nightly-wipe"}, RollbackSteps: []string{"t7-nightly-wipe"},
		ApprovedAt: envelope.Approval.ApprovedAt, ApprovalValidUntil: envelope.Approval.ValidUntil,
	})
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func resealWipeClaim(t *testing.T, claim control.VerifiedPhaseClaim) control.VerifiedPhaseClaim {
	t.Helper()
	sealed, encoded, err := control.SealBootstrapPhaseClaimV1(claim.Record)
	if err != nil {
		t.Fatal(err)
	}
	claim.Record, claim.Bytes = sealed, encoded
	claim.Ref.RecordSHA256 = sealed.RecordSHA256
	claim.Ref.Descriptor.Size = int64(len(encoded))
	claim.Ref.Descriptor.CRC32C = crc32.Checksum(encoded, crc32.MakeTable(crc32.Castagnoli))
	return claim
}
