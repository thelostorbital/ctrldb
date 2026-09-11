// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

const otherPlanID = "plan-fedcba9876543210"

var happyStates = []domain.OperationState{
	domain.OperationDiscover, domain.OperationValidate, domain.OperationPlan, domain.OperationLock,
	domain.OperationExecute, domain.OperationVerify, domain.OperationDocument, domain.OperationComplete,
}

func TestPreviewIsNonMutating(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	preview, err := fixture.engine.Preview(fixture.plan)
	if err != nil {
		t.Fatalf("Preview() unexpected error: %v", err)
	}
	if len(preview.Steps) != 18 || preview.PointOfNoReturnStep != "k1b-audit-retention-lock" || preview.DocumentHash != fixture.plan.DocumentHash() {
		t.Fatalf("Preview() = %+v", preview)
	}
	if len(fixture.store.calls) != 0 || fixture.provider.observeCalls != 0 || len(fixture.provider.applies) != 0 {
		t.Fatalf("plan-only touched store %v, observer %d, adapters %d", fixture.store.calls, fixture.provider.observeCalls, len(fixture.provider.applies))
	}
}

func TestExecuteCompletesFirstBootstrapAndOpensHarness(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	report, err := fixture.run()
	if err != nil {
		t.Fatalf("Execute() unexpected error: %v (report %+v)", err, report)
	}
	if report.State != domain.OperationComplete || report.BootstrapPhase != isolation.BootstrapPhaseOpen ||
		report.TestUsability != isolation.TestUsabilityUsable || !report.PointOfNoReturnCrossed {
		t.Fatalf("report = %+v", report)
	}
	if !slices.Equal(fixture.store.states(), happyStates) {
		t.Fatalf("journal states = %v", fixture.store.states())
	}
	want := make([]string, 0)
	for _, intent := range fixture.plan.Intents() {
		if intent.Kind != bootstrap.IntentIsolationGate {
			want = append(want, intent.StepID)
		}
	}
	if !slices.Equal(fixture.provider.appliedSteps(), want) {
		t.Fatalf("applied steps = %v", fixture.provider.appliedSteps())
	}
	for _, authorization := range fixture.provider.applies {
		if authorization.PlanDocumentSHA256 != fixture.plan.DocumentHash() || authorization.PlanV1Hash != fixture.plan.Plan().PlanHash ||
			authorization.OperationID != testOperationID || authorization.ExecutingIdentity != domain.IdentityHuman {
			t.Fatalf("authorization = %+v", authorization)
		}
	}
	if fixture.store.lock.State != LockReleased || fixture.store.calls["ReplaceHarnessState"] != 1 {
		t.Fatalf("lock %+v replace calls %d", fixture.store.lock, fixture.store.calls["ReplaceHarnessState"])
	}
}

func TestApprovalMismatchOrExpiryBlocksEveryMutation(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*harness, *ApprovalProof){
		"document hash": func(_ *harness, approval *ApprovalProof) { approval.PlanDocumentSHA256 = testEnvelope },
		"plan v1 hash":  func(_ *harness, approval *ApprovalProof) { approval.PlanV1Hash = testEnvelope },
		"other plan id": func(_ *harness, approval *ApprovalProof) { approval.ApprovalToken = otherPlanID },
		"principal":     func(_ *harness, approval *ApprovalProof) { approval.Principal = "someone-else@example.invalid" },
		"class":         func(_ *harness, approval *ApprovalProof) { approval.ApprovalClass = domain.ApprovalDestructive },
		"expired":       func(_ *harness, approval *ApprovalProof) { approval.ValidUntil = testNow.Add(90 * time.Second) },
		"plan expired":  func(fixture *harness, _ *ApprovalProof) { fixture.clock.now = testNow.Add(2 * time.Hour) },
		"not effective": func(_ *harness, approval *ApprovalProof) { approval.ApprovedAt = testNow.Add(30 * time.Minute) },
		"beyond plan":   func(_ *harness, approval *ApprovalProof) { approval.ValidUntil = testNow.Add(2 * time.Hour) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fixture := newHarness(t)
			approval := fixtureApproval(fixture.plan)
			mutate(fixture, &approval)
			_, err := fixture.engine.Execute(t.Context(), RunRequest{Plan: fixture.plan, Approval: approval, OperationID: testOperationID})
			if err == nil {
				t.Fatalf("Execute() succeeded with a %s mismatch", name)
			}
			if !errors.Is(err, ErrApprovalInvalid) && !errors.Is(err, ErrPlanExpired) && !errors.Is(err, ErrInvalidRun) {
				t.Fatalf("Execute() error = %v", err)
			}
			if len(fixture.provider.applies) != 0 || len(fixture.provider.present) != 0 {
				t.Fatalf("%s mismatch reached an adapter: %v", name, fixture.provider.appliedSteps())
			}
			if len(fixture.store.journal) != 0 || len(fixture.store.claims) != 0 || fixture.store.harness != nil || fixture.store.lockGeneration != 0 {
				t.Fatalf("%s mismatch changed durable state: calls=%v journal=%d claims=%d harness=%v lockGeneration=%d",
					name, fixture.store.calls, len(fixture.store.journal), len(fixture.store.claims), fixture.store.harness != nil, fixture.store.lockGeneration)
			}
		})
	}
}

func TestApprovalExpiryDuringReadOnlyPreflightBlocksEveryDurableWrite(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.store.readEnvelopeHook = func() {
		fixture.clock.Advance(2 * time.Hour)
	}
	_, err := fixture.run()
	if !errors.Is(err, ErrApprovalInvalid) {
		t.Fatalf("Execute() = %v", err)
	}
	if len(fixture.provider.applies) != 0 || len(fixture.store.journal) != 0 || len(fixture.store.claims) != 0 ||
		fixture.store.harness != nil || fixture.store.lockGeneration != 0 {
		t.Fatalf("expired preflight changed durable/provider state: applies=%v journal=%d claims=%d harness=%v lockGeneration=%d",
			fixture.provider.appliedSteps(), len(fixture.store.journal), len(fixture.store.claims), fixture.store.harness != nil, fixture.store.lockGeneration)
	}
}

func TestCorruptReturnedStepClaimCannotAuthorizeMutation(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.store.claimResponseMutate = func(record *StepClaimRecord) {
		record.Claim.AbsentResourceIDs = append(record.Claim.AbsentResourceIDs, "foreign-resource")
	}
	_, err := fixture.run()
	if !errors.Is(err, ErrOperationPaused) {
		t.Fatalf("Execute() = %v", err)
	}
	if len(fixture.provider.applies) != 0 {
		t.Fatalf("corrupt claim reached provider: %v", fixture.provider.appliedSteps())
	}
}

func TestCorruptLoadedStepClaimIsRejectedBeforeExecution(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.store.claims = []StepClaimRecord{{
		Generation: 1,
		Claim: StepClaim{
			OperationID: testOperationID, StepID: "k1a-audit-handoff", Attempt: 1,
			ObservationRevision: strings.Repeat("c", 64), ObservedAt: testNow.Add(time.Minute),
			ClaimedAt: testNow.Add(time.Minute), AbsentResourceIDs: []string{"foreign-resource"},
		},
	}}
	_, err := fixture.run()
	if !errors.Is(err, ErrJournalInvalid) {
		t.Fatalf("Execute() with corrupt loaded claim = %v", err)
	}
	if len(fixture.provider.applies) != 0 || fixture.store.calls["AppendJournalEntry"] != 0 {
		t.Fatalf("corrupt claim reached execution: applies=%v appends=%d", fixture.provider.appliedSteps(), fixture.store.calls["AppendJournalEntry"])
	}
}

func TestCorruptLoadedStepClaimFailsClosed(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.store.claims = []StepClaimRecord{{
		Generation: 1,
		Claim: StepClaim{
			OperationID: testOperationID, StepID: "t1-network", Attempt: 1,
			ObservationRevision: strings.Repeat("a", 64), ObservedAt: testNow, ClaimedAt: testNow,
			AbsentResourceIDs: []string{"foreign-resource"},
		},
	}}
	_, err := fixture.run()
	if !errors.Is(err, ErrJournalInvalid) {
		t.Fatalf("Execute() = %v", err)
	}
	if len(fixture.provider.applies) != 0 || len(fixture.store.journal) != 0 {
		t.Fatalf("corrupt loaded claim changed state: applies=%v journal=%d", fixture.provider.appliedSteps(), len(fixture.store.journal))
	}
}

func TestObservationClassificationRejectsDuplicateAndUnexpectedResources(t *testing.T) {
	t.Parallel()
	for name, resources := range map[string][]ResourceObservation{
		"duplicate": {
			{ResourceID: "audit-bucket", State: ResourceAbsent},
			{ResourceID: "audit-bucket", State: ResourceDesired},
		},
		"unexpected": {
			{ResourceID: "audit-bucket", State: ResourceDesired},
			{ResourceID: "foreign-bucket", State: ResourceDesired},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			summary := classifyObservation(StepObservation{Resources: resources}, []string{"audit-bucket"})
			if !summary.unknown || summary.allDesired {
				t.Fatalf("classification = %+v", summary)
			}
		})
	}
}

func TestDuplicateOrUnexpectedObservationNeverReachesProviderMutation(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*fakeProvider){
		"duplicate":  func(provider *fakeProvider) { provider.duplicateObserve = true },
		"unexpected": func(provider *fakeProvider) { provider.unexpectedObserve = true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fixture := newHarness(t)
			mutate(fixture.provider)
			report, err := fixture.run()
			if !errors.Is(err, ErrDrift) || report.State != domain.OperationPaused {
				t.Fatalf("Execute() = %+v, %v", report, err)
			}
			if len(fixture.provider.applies) != 0 {
				t.Fatalf("invalid observation reached provider mutation: %v", fixture.provider.appliedSteps())
			}
		})
	}
}

func TestStaleObservationBlocksBeforeAnyAdapterCall(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.staleObserve = true
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationPaused) || !errors.Is(err, ErrDrift) {
		t.Fatalf("Execute() error = %v", err)
	}
	if len(fixture.provider.applies) != 0 || report.State != domain.OperationPaused || !report.Resumable {
		t.Fatalf("stale observation reached adapters %v, report %+v", fixture.provider.appliedSteps(), report)
	}
}

func TestLockHeldByAnotherOperationRefuses(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.store.foreignHolder = true
	_, err := fixture.run()
	if !errors.Is(err, ErrLockHeld) || len(fixture.provider.applies) != 0 {
		t.Fatalf("Execute() error = %v, applies %v", err, fixture.provider.appliedSteps())
	}
}

func TestLockLossStopsAtTheBoundaryWithoutGuessing(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.failures["k2-control-bucket"] = []error{&lockDropper{fixture: fixture}}
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationPaused) || !errors.Is(err, ErrLockLost) {
		t.Fatalf("Execute() error = %v", err)
	}
	if report.State != domain.OperationPaused || report.PauseReason != pauseReasonLockLost {
		t.Fatalf("report = %+v", report)
	}
	if fixture.provider.hasApplied("k3-bucket-iam") || len(fixture.provider.compensates) != 0 {
		t.Fatalf("engine continued after lock loss: %v", fixture.provider.appliedSteps())
	}
}

// lockDropper is a transient failure that also drops the lock generation, so
// the next boundary heartbeat fails exactly like a takeover would.
type lockDropper struct{ fixture *harness }

func (dropper *lockDropper) Error() string { return "step failed: transient (not-occurred)" }
func (dropper *lockDropper) Unwrap() error {
	dropper.fixture.store.refreshFails = true
	return &StepFailure{Class: domain.RetryFailureTransient, Mutation: domain.MutationNotOccurred, Summary: "transient"}
}

func TestBoundedRetryThenSuccess(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	transient := &StepFailure{Class: domain.RetryFailureTransient, Mutation: domain.MutationNotOccurred, Summary: "429"}
	fixture.provider.failures["t1-network"] = []error{transient, transient}
	report, err := fixture.run()
	if err != nil {
		t.Fatalf("Execute() unexpected error: %v", err)
	}
	if !slices.Equal(fixture.provider.sleeps, []time.Duration{5 * time.Second, 10 * time.Second}) {
		t.Fatalf("sleeps = %v", fixture.provider.sleeps)
	}
	for _, step := range report.Steps {
		if step.StepID == "t1-network" && step.Attempts != 3 {
			t.Fatalf("t1 attempts = %d", step.Attempts)
		}
	}
}

func TestUnknownMutationNeverRetriesAndPauses(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.failures["t2-subnet"] = []error{errors.New("connection reset before response")}
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationPaused) || report.State != domain.OperationPaused || len(fixture.provider.sleeps) != 0 {
		t.Fatalf("Execute() = %+v, %v, sleeps %v", report, err, fixture.provider.sleeps)
	}
	if fixture.provider.hasApplied("t3-nat") || len(fixture.provider.compensates) != 0 {
		t.Fatalf("unknown mutation continued or rolled back: %v", fixture.provider.appliedSteps())
	}
	// Resume: the subnet now exists exactly as desired, so rediscovery
	// classifies the unobserved attempt as complete without a second write.
	fixture.provider.present["test-subnet"] = true
	fixture.provider.applied["t2-subnet"] = true
	report, err = fixture.run()
	if err != nil || report.State != domain.OperationComplete {
		t.Fatalf("resume = %+v, %v", report, err)
	}
	if applied := fixture.provider.appliedSteps(); slices.Index(applied, "t2-subnet") != len(applied)-1-slices.Index(slices.Clone(reverse(applied)), "t2-subnet") {
		t.Fatalf("t2 applied twice: %v", applied)
	}
}

func TestResumeAfterCrashAtEveryDurableBoundary(t *testing.T) {
	t.Parallel()
	baseline := newHarness(t)
	if _, err := baseline.run(); err != nil {
		t.Fatalf("baseline Execute() unexpected error: %v", err)
	}
	total := uint64(len(baseline.store.journal))
	for sequence := uint64(1); sequence <= total; sequence++ {
		t.Run(fmt.Sprintf("%02d-%s", sequence, baseline.store.journal[sequence-1].Kind), func(t *testing.T) {
			t.Parallel()
			fixture := newHarness(t)
			fixture.store.crashAtSeq = sequence
			if _, err := fixture.run(); !errors.Is(err, ErrJournalInvalid) {
				t.Fatalf("crash run error = %v", err)
			}
			fixture.clock.now = fixture.clock.Peek().Add(time.Minute)
			report, err := fixture.run()
			if err != nil {
				t.Fatalf("resume Execute() unexpected error: %v (report %+v)", err, report)
			}
			if report.State != domain.OperationComplete || report.BootstrapPhase != isolation.BootstrapPhaseOpen {
				t.Fatalf("resume report = %+v", report)
			}
			applied := fixture.provider.appliedSteps()
			counts := make(map[string]int)
			for _, step := range applied {
				counts[step]++
			}
			for step, count := range counts {
				if count != 1 {
					t.Fatalf("step %s applied %d times across crash and resume", step, count)
				}
			}
		})
	}
}

func TestCompensationTouchesOnlyRecordedResources(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.present["test-network"] = true
	failure := &StepFailure{Class: domain.RetryFailureTransient, Mutation: domain.MutationNotOccurred, Summary: "quota"}
	fixture.provider.failures["t3-nat"] = []error{failure, failure, failure}
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationCancelled) || report.State != domain.OperationVerifiedRollback {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	compensated := fixture.provider.compensated
	for _, forbidden := range []string{"test-network", "audit-bucket", "control-bucket", "test-router", "test-nat"} {
		if slices.Contains(compensated, forbidden) {
			t.Fatalf("compensation touched %s: %v", forbidden, compensated)
		}
	}
	for _, expected := range []string{"test-subnet"} {
		if !slices.Contains(compensated, expected) {
			t.Fatalf("compensation skipped recorded %s: %v", expected, compensated)
		}
	}
	if !report.PointOfNoReturnCrossed || !fixture.provider.present["audit-bucket"] || !fixture.provider.present["control-bucket"] {
		t.Fatalf("permanent buckets were not preserved after PONR: %+v present %v", report, fixture.provider.present)
	}
	for _, authorization := range fixture.provider.compensates {
		if authorization.OperationID != testOperationID || authorization.PlanV1Hash != fixture.plan.Plan().PlanHash {
			t.Fatalf("compensation authorization = %+v", authorization)
		}
	}
}

func TestControlBucketIsPreservedOnceDurableSeedsExistWithoutNewPONRMutation(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.present["audit-bucket"] = true
	fixture.provider.applied["k1a-audit-handoff"] = true
	fixture.provider.applied["k1b-audit-retention-lock"] = true
	failure := &StepFailure{Class: domain.RetryFailureTransient, Mutation: domain.MutationNotOccurred, Summary: "quota"}
	fixture.provider.failures["t1-network"] = []error{failure, failure, failure}
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationCancelled) || report.State != domain.OperationVerifiedRollback {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	if report.PointOfNoReturnCrossed || !fixture.provider.present["control-bucket"] || slices.Contains(fixture.provider.compensated, "control-bucket") {
		t.Fatalf("durable control bucket was not preserved: report=%+v compensated=%v", report, fixture.provider.compensated)
	}
}

func TestCompensationRequiresFreshPermissionProof(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	trigger := &rollbackSafetyTrigger{fixture: fixture, denyProof: true}
	retry := &StepFailure{Class: domain.RetryFailureTransient, Mutation: domain.MutationNotOccurred, Summary: "quota"}
	fixture.provider.failures["t3-nat"] = []error{retry, retry, trigger}
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationFailed) || report.State != domain.OperationFailedCleanup {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	if len(fixture.provider.compensates) != 0 {
		t.Fatalf("compensation ran without fresh permission proof: %v", fixture.provider.compensated)
	}
}

func TestConflictingCompensationObservationStopsCleanup(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	trigger := &rollbackSafetyTrigger{fixture: fixture, conflictID: "test-subnet"}
	retry := &StepFailure{Class: domain.RetryFailureTransient, Mutation: domain.MutationNotOccurred, Summary: "quota"}
	fixture.provider.failures["t3-nat"] = []error{retry, retry, trigger}
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationFailed) || report.State != domain.OperationFailedCleanup {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	if len(fixture.provider.compensates) != 0 {
		t.Fatalf("conflicting observation reached compensation: %v", fixture.provider.compensated)
	}
}

func TestRollbackClaimRecoveryClassifiesVerifiedProviderState(t *testing.T) {
	t.Parallel()
	newRollback := func(t *testing.T) *harness {
		fixture := newHarness(t)
		failure := &StepFailure{Class: domain.RetryFailureTransient, Mutation: domain.MutationNotOccurred, Summary: "quota"}
		fixture.provider.failures["t3-nat"] = []error{failure, failure, failure}
		return fixture
	}
	baseline := newRollback(t)
	if _, err := baseline.run(); !errors.Is(err, ErrOperationCancelled) {
		t.Fatalf("baseline rollback error = %v", err)
	}
	var crashSequence uint64
	for _, entry := range baseline.store.journal {
		if entry.Kind == domain.JournalEntryStep && entry.Step.ID == rollbackStepPrefix+"t2-subnet" {
			crashSequence = entry.Sequence
			break
		}
	}
	if crashSequence == 0 {
		t.Fatal("baseline did not record subnet rollback")
	}
	fixture := newRollback(t)
	fixture.store.crashAtSeq = crashSequence
	if _, err := fixture.run(); !errors.Is(err, ErrJournalInvalid) {
		t.Fatalf("crash rollback error = %v", err)
	}
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationCancelled) || report.State != domain.OperationVerifiedRollback {
		t.Fatalf("resumed rollback = %+v, %v", report, err)
	}
	if countString(fixture.provider.compensated, "test-subnet") != 1 {
		t.Fatalf("subnet compensation count is not exactly one: %v", fixture.provider.compensated)
	}
}

func TestRollbackIsNotVerifiedWhenCompensationStateReappears(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.reappearAfterCompensate["test-subnet"] = true
	failure := &StepFailure{Class: domain.RetryFailureTransient, Mutation: domain.MutationNotOccurred, Summary: "quota"}
	fixture.provider.failures["t3-nat"] = []error{failure, failure, failure}
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationFailed) || report.State != domain.OperationFailedCleanup {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	assertStepOutcome(t, fixture.store.journal, rollbackStepPrefix+"t2-subnet", domain.StepUnknown, true)
}

func TestRollbackObservationOverridesUnderreportedMutation(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.underreportCompensation = "t2-subnet"
	failure := &StepFailure{Class: domain.RetryFailureTransient, Mutation: domain.MutationNotOccurred, Summary: "quota"}
	fixture.provider.failures["t3-nat"] = []error{failure, failure, failure}
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationCancelled) || report.State != domain.OperationVerifiedRollback {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	assertStepOutcome(t, fixture.store.journal, rollbackStepPrefix+"t2-subnet", domain.StepDone, true)
}

type rollbackSafetyTrigger struct {
	fixture    *harness
	denyProof  bool
	conflictID string
}

func (trigger *rollbackSafetyTrigger) Error() string { return "rollback safety trigger" }
func (trigger *rollbackSafetyTrigger) Unwrap() error {
	trigger.fixture.provider.proveDenied = trigger.denyProof
	if trigger.conflictID != "" {
		trigger.fixture.provider.conflicting[trigger.conflictID] = true
	}
	return &StepFailure{Class: domain.RetryFailureTransient, Mutation: domain.MutationNotOccurred, Summary: "quota"}
}

func countString(values []string, target string) int {
	count := 0
	for _, value := range values {
		if value == target {
			count++
		}
	}
	return count
}

func TestPartialToDesiredCrashRecoveryRecordsPointOfNoReturnMutation(t *testing.T) {
	t.Parallel()
	baseline := newHarness(t)
	if _, err := baseline.run(); err != nil {
		t.Fatalf("baseline Execute() unexpected error: %v", err)
	}
	var crashSequence uint64
	for _, entry := range baseline.store.journal {
		if entry.Kind == domain.JournalEntryStep && entry.Step.ID == "k1b-audit-retention-lock" {
			crashSequence = entry.Sequence
			break
		}
	}
	if crashSequence == 0 {
		t.Fatal("baseline did not journal the retention-lock step")
	}

	fixture := newHarness(t)
	fixture.store.crashAtSeq = crashSequence
	if _, err := fixture.run(); !errors.Is(err, ErrJournalInvalid) {
		t.Fatalf("crash run error = %v", err)
	}
	report, err := fixture.run()
	if err != nil {
		t.Fatalf("resume Execute() unexpected error: %v (report %+v)", err, report)
	}
	if !report.PointOfNoReturnCrossed {
		t.Fatalf("partial-to-desired recovery lost PONR: %+v", report)
	}
	for _, step := range report.Steps {
		if step.StepID == "k1b-audit-retention-lock" && !step.MutationOccurred {
			t.Fatalf("retention-lock recovery recorded no mutation: %+v", step)
		}
	}
}

func TestPointOfNoReturnCrossesOnlyWhenLockMutationObserved(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	failure := &StepFailure{Class: domain.RetryFailureTransient, Mutation: domain.MutationNotOccurred, Summary: "412"}
	fixture.provider.failures["k1b-audit-retention-lock"] = []error{failure, failure, failure}
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationPaused) || report.PointOfNoReturnCrossed {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	fixture.provider.cancel = true
	report, err = fixture.run()
	if !errors.Is(err, ErrOperationCancelled) || report.State != domain.OperationVerifiedRollback {
		t.Fatalf("cancel after pause = %+v, %v", report, err)
	}
	if !slices.Equal(fixture.provider.compensated, []string{"control-bucket", "audit-bucket"}) {
		t.Fatalf("compensated = %v", fixture.provider.compensated)
	}
}

func TestCancellationBeforeAnyMutationCancelsCleanly(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.cancel = true
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationCancelled) || report.State != domain.OperationCancelled || len(fixture.provider.applies) != 0 {
		t.Fatalf("Execute() = %+v, %v, applies %v", report, err, fixture.provider.appliedSteps())
	}
}

func TestCancellationAfterPointOfNoReturnIsRefused(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.failures["k3-bucket-iam"] = []error{&cancelTrigger{fixture: fixture}}
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationPaused) || report.State != domain.OperationPaused {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	if len(fixture.provider.compensates) != 0 || !fixture.provider.present["audit-bucket"] {
		t.Fatalf("cancellation after PONR compensated: %v", fixture.provider.compensated)
	}
}

type cancelTrigger struct{ fixture *harness }

func (trigger *cancelTrigger) Error() string { return "step failed: transient (not-occurred)" }
func (trigger *cancelTrigger) Unwrap() error {
	trigger.fixture.provider.cancel = true
	return &StepFailure{Class: domain.RetryFailureTransient, Mutation: domain.MutationNotOccurred, Summary: "transient"}
}

func TestPendingBlockadeAdmitsOnlyThisEnvelope(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.gateFails = true
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationPaused) || report.BootstrapPhase != isolation.BootstrapPhasePending || report.TestUsability != isolation.TestUsabilityUnusable {
		t.Fatalf("T8 failure report = %+v, %v", report, err)
	}
	if fixture.store.calls["ReplaceHarnessState"] != 0 {
		t.Fatalf("T8 failure attempted the open transition")
	}
	state := fixture.store.harness.State
	seed, _ := HarnessSeed(fixture.plan, testOperationID, fixture.store.envelope, fixtureApproval(fixture.plan))
	expected := harnessExpectation(seed)
	for _, action := range []isolation.HarnessAction{isolation.HarnessActionIntegrationTest, isolation.HarnessActionDestructiveTest, isolation.HarnessActionUnrelatedMutation} {
		err := isolation.AdmitHarnessAction(state, isolation.HarnessAdmissionRequest{
			Action: action, WorkflowID: bootstrap.WorkflowID, Plan: expected.ApprovedPlan, OperationID: testOperationID,
			BootstrapEnvelopeHash: testEnvelope, StepID: "t1-network", Expected: expected, Now: fixture.clock.Peek(),
		})
		if !errors.Is(err, isolation.ErrHarnessAdmissionDenied) {
			t.Fatalf("%s admitted before T8: %v", action, err)
		}
	}
	err = isolation.AdmitHarnessAction(state, isolation.HarnessAdmissionRequest{
		Action: isolation.HarnessActionBootstrapStep, WorkflowID: bootstrap.WorkflowID, Plan: expected.ApprovedPlan,
		OperationID: "op-00000000000000bb", BootstrapEnvelopeHash: testEnvelope, StepID: "t1-network", Expected: expected, Now: fixture.clock.Peek(),
	})
	if !errors.Is(err, isolation.ErrHarnessAdmissionDenied) {
		t.Fatalf("foreign operation admitted before T8: %v", err)
	}
}

func TestT8TransitionIsCompareAndSwap(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.store.replaceBumps = true
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationFailed) || report.State != domain.OperationCompleteWithFailedVerification {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	if fixture.store.harness.State.BootstrapPhase() != isolation.BootstrapPhasePending {
		t.Fatalf("harness opened despite generation change")
	}
}

func TestT8TransitionValidatesExactPendingHarnessBinding(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.gateHook = func() {
		seed, err := HarnessSeed(fixture.plan, testOperationID, fixture.store.envelope, fixtureApproval(fixture.plan))
		if err != nil {
			t.Errorf("HarnessSeed() = %v", err)
			return
		}
		seed.OperationID = "op-00000000000000bb"
		foreign, err := isolation.NewPendingHarnessStateV1(seed)
		if err != nil {
			t.Errorf("NewPendingHarnessStateV1() = %v", err)
			return
		}
		fixture.store.mu.Lock()
		defer fixture.store.mu.Unlock()
		fixture.store.harness.State = foreign
	}
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationPaused) || report.State != domain.OperationPaused {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	if fixture.store.calls["ReplaceHarnessState"] != 0 {
		t.Fatalf("misbound pending state reached open CAS")
	}
}

func TestGateRefusalsNeverReachAdapters(t *testing.T) {
	t.Parallel()
	t.Run("permission", func(t *testing.T) {
		t.Parallel()
		fixture := newHarness(t)
		fixture.provider.proveDenied = true
		_, err := fixture.run()
		if !errors.Is(err, ErrPermissionRevalidation) || len(fixture.provider.applies) != 0 {
			t.Fatalf("Execute() error = %v, applies %v", err, fixture.provider.appliedSteps())
		}
	})
	t.Run("credential", func(t *testing.T) {
		t.Parallel()
		fixture := newHarness(t)
		fixture.provider.credFails = true
		_, err := fixture.run()
		if !errors.Is(err, ErrOperationPaused) || len(fixture.provider.applies) != 0 {
			t.Fatalf("Execute() error = %v, applies %v", err, fixture.provider.appliedSteps())
		}
	})
	t.Run("conflicting resource", func(t *testing.T) {
		t.Parallel()
		fixture := newHarness(t)
		fixture.provider.conflicting["audit-bucket"] = true
		_, err := fixture.run()
		if !errors.Is(err, ErrDrift) || len(fixture.provider.applies) != 0 {
			t.Fatalf("Execute() error = %v, applies %v", err, fixture.provider.appliedSteps())
		}
	})
}

func TestPermissionProofIsFollowedByFreshGatewayAuthorization(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.proveDelays["k1a-audit-handoff"] = 3 * time.Minute
	if _, err := fixture.run(); err != nil {
		t.Fatalf("Execute() unexpected error: %v", err)
	}
	var proof, applied *MutationAuthorization
	for index := range fixture.provider.proveCalls {
		if fixture.provider.proveCalls[index].StepID == "k1a-audit-handoff" {
			proof = &fixture.provider.proveCalls[index]
			break
		}
	}
	for index := range fixture.provider.applies {
		if fixture.provider.applies[index].StepID == "k1a-audit-handoff" {
			applied = &fixture.provider.applies[index]
			break
		}
	}
	if proof == nil || applied == nil || !applied.Now.After(proof.Now) {
		t.Fatalf("proof authorization %+v, provider authorization %+v", proof, applied)
	}
}

func TestPermissionProofHonoursExecutionContextDeadline(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.proveWaitForCancel = "k1a-audit-handoff"
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	_, err := fixture.engine.Execute(ctx, RunRequest{
		Plan: fixture.plan, Approval: fixtureApproval(fixture.plan), OperationID: testOperationID,
	})
	if !errors.Is(err, ErrPermissionRevalidation) {
		t.Fatalf("Execute() = %v", err)
	}
	if len(fixture.provider.applies) != 0 {
		t.Fatalf("timed-out proof reached provider mutation: %v", fixture.provider.appliedSteps())
	}
}

func TestProviderDriftDuringPermissionProofStopsBeforeMutation(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.proveHook = func(stepID string) {
		if stepID == "k1a-audit-handoff" {
			fixture.provider.present["audit-bucket"] = true
		}
	}
	report, err := fixture.run()
	if !errors.Is(err, ErrDrift) || report.State != domain.OperationPaused {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	if len(fixture.provider.applies) != 0 {
		t.Fatalf("provider drift reached mutation: %v", fixture.provider.appliedSteps())
	}
}

func TestSuccessfulApplyRequiresFreshExactPostChangeObservation(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.applyWithoutState = "k1a-audit-handoff"
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationPaused) || report.State != domain.OperationPaused {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	if !slices.Equal(fixture.provider.appliedSteps(), []string{"k1a-audit-handoff"}) {
		t.Fatalf("engine continued after unverified success: %v", fixture.provider.appliedSteps())
	}
	assertStepOutcome(t, fixture.store.journal, "k1a-audit-handoff", domain.StepUnknown, false)
}

func TestPostChangeObservationOverridesUnderreportedMutation(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.underreportMutation = "k1a-audit-handoff"
	report, err := fixture.run()
	if err != nil || report.State != domain.OperationComplete {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	assertStepOutcome(t, fixture.store.journal, "k1a-audit-handoff", domain.StepDone, true)
}

func TestInvalidCreatedResourceMetadataFailsClosedAsUnknown(t *testing.T) {
	t.Parallel()
	for name, created := range map[string][]string{
		"unclaimed": {"foreign-resource"},
		"duplicate": {"audit-bucket", "audit-bucket"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fixture := newHarness(t)
			fixture.provider.createdOverride["k1a-audit-handoff"] = created
			report, err := fixture.run()
			if !errors.Is(err, ErrOperationPaused) || report.State != domain.OperationPaused {
				t.Fatalf("Execute() = %+v, %v", report, err)
			}
			if !slices.Equal(fixture.provider.appliedSteps(), []string{"k1a-audit-handoff"}) {
				t.Fatalf("engine continued after invalid adapter metadata: %v", fixture.provider.appliedSteps())
			}
			assertStepOutcome(t, fixture.store.journal, "k1a-audit-handoff", domain.StepUnknown, false)
		})
	}
}

func assertStepOutcome(t *testing.T, journal []domain.JournalEntry, stepID string, want domain.StepOutcome, mutation bool) {
	t.Helper()
	for _, entry := range journal {
		if entry.Kind == domain.JournalEntryStep && entry.Step != nil && entry.Step.ID == stepID {
			if entry.Step.Outcome != want || entry.Step.MutationOccurred != mutation {
				t.Fatalf("step %s = %+v, want outcome %s mutation %t", stepID, entry.Step, want, mutation)
			}
			return
		}
	}
	t.Fatalf("step %s was not journaled", stepID)
}

func TestClockRegressionAfterClaimFailsClosedBeforeProviderMutation(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.proveDelays["k1a-audit-handoff"] = -time.Minute
	report, err := fixture.run()
	if !errors.Is(err, ErrClockRegression) {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	if len(fixture.provider.applies) != 0 || len(fixture.provider.present) != 0 {
		t.Fatalf("clock regression reached provider mutation: %v", fixture.provider.appliedSteps())
	}
}

func TestProviderErrorsAreSanitizedBeforeReturning(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	const marker = "SECRET_MARKER_provider_error"
	fixture.provider.proveErr = errors.New("permission probe access_token=" + marker)
	_, err := fixture.run()
	if err == nil || strings.Contains(err.Error(), marker) || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("returned error was not sanitized: %v", err)
	}
	if len(fixture.provider.applies) != 0 {
		t.Fatalf("failed proof reached provider mutation: %v", fixture.provider.appliedSteps())
	}
}

func TestPausedReportResumabilityUsesCurrentDeadlines(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.proveDenied = true
	run, err := fixture.engine.openSession(t.Context(), RunRequest{
		Plan: fixture.plan, Approval: fixtureApproval(fixture.plan), OperationID: testOperationID,
	})
	if err != nil {
		t.Fatalf("openSession() = %v", err)
	}
	if err := run.drive(); !errors.Is(err, ErrOperationPaused) {
		t.Fatalf("drive() = %v", err)
	}
	if report := run.report(); !report.Resumable {
		t.Fatalf("fresh pause not resumable: %+v", report)
	}
	fixture.clock.Advance(2 * time.Hour)
	if report := run.report(); report.Resumable {
		t.Fatalf("expired pause still reported resumable: %+v", report)
	}
}

func TestPausedReportRecomputesResumabilityFromCurrentDeadline(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.staleObserve = true
	run, err := fixture.engine.openSession(t.Context(), RunRequest{Plan: fixture.plan, Approval: fixtureApproval(fixture.plan), OperationID: testOperationID})
	if err != nil {
		t.Fatalf("openSession() = %v", err)
	}
	if err := run.drive(); !errors.Is(err, ErrOperationPaused) {
		t.Fatalf("drive() = %v", err)
	}
	if !run.report().Resumable {
		t.Fatal("fresh pause was not resumable")
	}
	fixture.clock.Advance(2 * time.Hour)
	if run.report().Resumable {
		t.Fatal("expired pause remained resumable")
	}
}

func TestExpiredLockAfterLongT8CannotOpenHarness(t *testing.T) {
	t.Parallel()
	fixture := newHarness(t)
	fixture.provider.gateDelay = LockLease + time.Second
	report, err := fixture.run()
	if !errors.Is(err, ErrOperationPaused) || !errors.Is(err, ErrLockLost) || report.State != domain.OperationPaused {
		t.Fatalf("Execute() = %+v, %v", report, err)
	}
	if fixture.store.harness.State.BootstrapPhase() != isolation.BootstrapPhasePending || fixture.store.calls["ReplaceHarnessState"] != 0 {
		t.Fatalf("expired lock opened harness: state=%s replaces=%d", fixture.store.harness.State.BootstrapPhase(), fixture.store.calls["ReplaceHarnessState"])
	}
}

func TestTamperedSavedPlanIsRejected(t *testing.T) {
	t.Parallel()
	plan := fixturePlan(t)
	canonical, err := plan.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON() unexpected error: %v", err)
	}
	if _, err := bootstrap.ParseCompiledPlan(canonical); err != nil {
		t.Fatalf("ParseCompiledPlan(canonical) unexpected error: %v", err)
	}
	tampered := bytes.Replace(canonical, []byte("ctrldb-test-subnet"), []byte("ctrldb-prod-subnet"), 1)
	if !bytes.Contains(canonical, []byte("ctrldb-test-subnet")) {
		t.Fatalf("fixture plan does not contain the subnet name")
	}
	if _, err := bootstrap.ParseCompiledPlan(tampered); !errors.Is(err, bootstrap.ErrInvalidCompiledPlan) {
		t.Fatalf("tampered plan accepted: %v", err)
	}
}

func TestHarnessFingerprintsAreDerivedFromTheSealedPlan(t *testing.T) {
	t.Parallel()
	plan := fixturePlan(t)
	first, err := HarnessFingerprints(plan)
	if err != nil {
		t.Fatalf("HarnessFingerprints() unexpected error: %v", err)
	}
	second, _ := HarnessFingerprints(plan)
	image := plan.DesiredState().NightlyWipe.RunJob.ImageReference
	if first != second || first.Image != image[strings.LastIndex(image, "@sha256:")+len("@sha256:"):] {
		t.Fatalf("fingerprints unstable: %+v vs %+v", first, second)
	}
}

func reverse(values []string) []string {
	result := slices.Clone(values)
	slices.Reverse(result)
	return result
}
