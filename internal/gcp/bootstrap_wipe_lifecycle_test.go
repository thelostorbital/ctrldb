// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

type wipeLifecycleRunFake struct {
	t                *testing.T
	mutex            sync.Mutex
	storage          *gcloudStorageFake
	jobSpec          RunJobSpec
	schedulerSpec    SchedulerJobSpec
	firstRecord      cleanup.WipeRecordV1
	jobPresent       bool
	schedulerPresent bool
	calls            []string
}

// RoundTrip is Cloud Run v1 and Cloud Scheduler v1 for the wipe lifecycle.
// Each request is recorded as the equivalent command line; executing the
// job writes the first wipe plan record into the control bucket fake.
func (fake *wipeLifecycleRunFake) RoundTrip(req *http.Request) (*http.Response, error) {
	fake.mutex.Lock()
	defer fake.mutex.Unlock()
	reply := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	}
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}
	record := func(line string) { fake.calls = append(fake.calls, line) }
	schedulerName := schedulerAPI[4:] + "/ctrldb-test-wipe-schedule"
	switch req.URL.Host + " " + req.Method + " " + req.URL.Path {
	case "us-central1-run.googleapis.com GET " + runAPIJobs:
		record("run jobs list")
		if !fake.jobPresent {
			return reply(200, `{}`)
		}
		return reply(200, `{"items":[{"metadata":{"name":"`+runTestJob+`","uid":"`+runTestJobUID+`"}}]}`)
	case "us-central1-run.googleapis.com GET " + runAPIJob:
		record("run jobs describe")
		if !fake.jobPresent {
			return reply(404, `{"error":{"code":404}}`)
		}
		// The job as the API holds it: the fixed document of jobSpec, ready.
		created, err := runJobExpectedCreate(runTestProject, fake.jobSpec, "0123456789ab")
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(runAPIJobDocument(fake.t, created))
		return reply(200, string(raw))
	case "us-central1-run.googleapis.com POST " + runAPIJobs:
		record("run jobs create")
		fake.jobPresent = true
		raw, _ := json.Marshal(runAPIJobDocument(fake.t, body))
		return reply(200, string(raw))
	case "us-central1-run.googleapis.com POST " + runAPIJob + ":run":
		record("run jobs execute")
		encoded, err := fake.firstRecord.CanonicalJSON()
		if err != nil {
			return nil, err
		}
		fake.storage.mutex.Lock()
		fake.storage.generation++
		fake.storage.buckets[storageTestControl].objects[planObjectName(fake.firstRecord)] = fakeStoredObject{
			generation: fake.storage.generation, content: encoded,
		}
		fake.storage.mutex.Unlock()
		return reply(200, `{"metadata":{"name":"ctrldb-test-wipe-x7k2p","namespace":"`+runTestProject+`"}}`)
	case "us-central1-run.googleapis.com GET " + runAPIExecution:
		record("run executions describe")
		return reply(200, `{"apiVersion":"run.googleapis.com/v1","kind":"Execution","metadata":{"name":"ctrldb-test-wipe-x7k2p","uid":"abcdef01-2345-6789-abcd-ef0123456789","generation":1,"labels":{"run.googleapis.com/job":"`+runTestJob+`"}},"spec":{"taskCount":1,"parallelism":1},"status":{"observedGeneration":1,"succeededCount":1,"startTime":"2026-09-09T20:00:00Z","completionTime":"2026-09-09T20:00:30Z","conditions":[{"type":"Completed","status":"True"}]}}`)
	case "cloudscheduler.googleapis.com GET " + schedulerAPI:
		record("scheduler jobs list")
		if !fake.schedulerPresent {
			return reply(200, `{}`)
		}
		return reply(200, `{"jobs":[{"name":"`+schedulerName+`"}]}`)
	case "cloudscheduler.googleapis.com GET " + schedulerAPI + "/ctrldb-test-wipe-schedule":
		record("scheduler jobs describe")
		if !fake.schedulerPresent {
			return reply(404, `{"error":{"code":404}}`)
		}
		return reply(200, schedulerJSON(fake.schedulerSpec.TargetURI(storageTestProject), schedulerOAuth))
	case "cloudscheduler.googleapis.com POST " + schedulerAPI:
		record("scheduler jobs create http")
		fake.schedulerPresent = true
		var created map[string]any
		_ = json.Unmarshal(body, &created)
		created["state"], created["userUpdateTime"] = "ENABLED", "2026-09-09T20:00:00Z"
		if retry, ok := created["retryConfig"].(map[string]any); ok {
			delete(retry, "retryCount")
			retry["maxDoublings"] = 5
		}
		raw, _ := json.Marshal(created)
		return reply(200, string(raw))
	}
	fake.t.Errorf("unexpected provider request %s %s", req.Method, req.URL)
	return nil, errors.New("unbound")
}

// attachWipeLifecycleRunFake serves the Run client's official clients from
// fake through the ADC identity fixture.
func attachWipeLifecycleRunFake(t *testing.T, client *RunClient, fake *wipeLifecycleRunFake) {
	t.Helper()
	fake.t = t
	saved := runBootstrapPollInterval
	runBootstrapPollInterval = time.Millisecond
	t.Cleanup(func() { runBootstrapPollInterval = saved })
	r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", runTestAccount), identityProjectFixture, 200)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "us-central1-run.googleapis.com" || req.URL.Host == "cloudscheduler.googleapis.com" {
			return fake.RoundTrip(req)
		}
		return base.RoundTrip(req)
	})
	client.googleIdentity = r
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
	attachWipeLifecycleRunFake(t, runClient, runFake)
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
	waitedAt := strings.Index(joined, "run executions describe")
	if executeAt < 0 || schedulerAt < 0 || executeAt >= schedulerAt || waitedAt < executeAt || waitedAt > schedulerAt {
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
