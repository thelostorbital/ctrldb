// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

type runT8Fixture struct {
	client    *RunClient
	fake      *wipeLifecycleRunFake
	store     *WipeRuntimeStore
	target    config.HarnessConfiguration
	preflight observation.HarnessPreflight
	claim     control.VerifiedPhaseClaim
	envelope  control.BootstrapEnvelopeV2
}

func prepareRunT8(t *testing.T) runT8Fixture {
	t.Helper()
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
	firstPlan, err := cleanup.Plan(cleanup.PlanInput{
		Policy: cleanup.WipePolicy{ProjectID: storageTestProject, MaxLifetime: time.Duration(desired.WipeMaxLifetimeSeconds) * time.Second},
		State:  state, Inventory: cleanup.Inventory{ProjectID: storageTestProject, Revision: strings.Repeat("8", 64),
			ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Minute), Exhaustive: true,
			Instances: []cleanup.InstanceObservation{}, Disks: []cleanup.DiskObservation{},
			Firewalls: []cleanup.FirewallObservation{}, Unsupported: []cleanup.UnsupportedObservation{}},
		LifetimeRecords: []cleanup.LifetimeRecord{}, History: cleanup.History{}, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	firstRecord, _ := firstPlan.Record()
	firstBytes, _ := firstRecord.CanonicalJSON()
	storageClient, storageFake := testStorageClient(t)
	storageClient.clock = func() time.Time { return now }
	storageFake.buckets[storageTestControl] = &fakeBucket{project: storageTestProject, state: map[string]any{"name": storageTestControl}, objects: map[string]fakeStoredObject{
		wipeHarnessStateName:        {generation: 3, content: stateBytes},
		planObjectName(firstRecord): {generation: 4, content: firstBytes},
	}}
	store, err := NewWipeRuntimeStore(storageClient, WipeRuntimeStoreTarget{
		Account: storageTestAccount, Project: storageTestProject,
		ControlBucket: storageTestControl, Environment: configuration.Environment(),
	})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := testRunClientWithClock(t, func() time.Time { return now })
	fake := &wipeLifecycleRunFake{
		storage: storageFake, jobSpec: jobSpec, schedulerSpec: schedulerSpec,
		firstRecord: firstRecord, jobPresent: true, schedulerPresent: true,
	}
	attachWipeLifecycleRunFake(t, client, fake)
	preflight := verifiedClaimPreflight(t, now)
	return runT8Fixture{
		client: client, fake: fake, store: store, target: configuration, preflight: preflight,
		claim: verifiedClaimForStep(t, plan, envelope, "t8-isolation-gate", preflight), envelope: envelope,
	}
}

func TestRunT8ReobservesExactWipeStateAndFirstRunWithoutMutation(t *testing.T) {
	fixture := prepareRunT8(t)
	evidence, err := fixture.client.verifyWipeForT8(context.Background(), fixture.claim, fixture.envelope, fixture.target, fixture.preflight, fixture.store)
	if err != nil {
		t.Fatalf("verifyWipeForT8() = %v", err)
	}
	if !runSHA256Pattern.MatchString(evidence.stateRevision) || !evidence.job.Matches || !evidence.scheduler.Matches ||
		evidence.firstRun.RunNumber != 1 || evidence.harnessState == "" || !evidence.validUntil.Equal(fixture.preflight.ValidUntil()) {
		t.Fatalf("T8 wipe evidence = %#v", evidence)
	}
	for _, call := range fixture.fake.calls {
		if strings.Contains(" "+call+" ", " create ") || strings.Contains(" "+call+" ", " update ") ||
			strings.Contains(" "+call+" ", " execute ") || strings.Contains(" "+call+" ", " delete ") {
			t.Fatalf("T8 mutated Run/Scheduler: %q", call)
		}
	}
}

func TestRunT8RejectsDriftAndUnverifiedClaimWithoutMutation(t *testing.T) {
	fixture := prepareRunT8(t)
	fixture.fake.jobSpec.ImageDigest = "us-docker.pkg.dev/example-project/ctrldb/ctrldb-wipe@sha256:" + strings.Repeat("f", 64)
	if _, err := fixture.client.verifyWipeForT8(context.Background(), fixture.claim, fixture.envelope, fixture.target, fixture.preflight, fixture.store); err == nil {
		t.Fatal("drifted job was accepted")
	}
	for _, call := range fixture.fake.calls {
		if strings.Contains(" "+call+" ", " create ") || strings.Contains(" "+call+" ", " execute ") {
			t.Fatalf("drift path mutated provider: %q", call)
		}
	}

	fixture = prepareRunT8(t)
	fixture.claim.Bytes = append([]byte(nil), fixture.claim.Bytes...)
	fixture.claim.Bytes[0] = '['
	if _, err := fixture.client.verifyWipeForT8(context.Background(), fixture.claim, fixture.envelope, fixture.target, fixture.preflight, fixture.store); err == nil || len(fixture.fake.calls) != 0 {
		t.Fatalf("tampered claim error/calls = %v/%d", err, len(fixture.fake.calls))
	}
}
