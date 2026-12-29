// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/redact"
	"github.com/thelostorbital/ctrldb/internal/workflow"
)

// cancelAtBoundary honours a cancellation request at a safe boundary. The
// engine pauses first so the workflow rules can route the request from the
// journaled observation: no mutation routes to CANCELLED, otherwise ROLLBACK.
func (run *session) cancelAtBoundary() error {
	if run.machine.State() != domain.OperationPaused {
		if err := run.pause(pauseReasonCancellation); err != nil {
			return err
		}
	}
	now, clockErr := run.currentTime()
	if clockErr != nil {
		return clockErr
	}
	request := workflow.CancellationRequest{
		OperationID: run.request.OperationID, PlanID: run.reviewed.PlanID,
		Sequence: uint64(len(run.entries) + 1), RequestedAt: now.Add(time.Second),
	}
	controller := workflow.CancellationController{}
	_, decision, err := controller.Request(run.machine, request, run.contract, run.entries)
	if err != nil {
		return fmt.Errorf("%w: cancellation refused: %v", ErrOperationPaused, err)
	}
	if decision.Action != workflow.CancellationCancel && decision.Action != workflow.CancellationRollback {
		return fmt.Errorf("%w: cancellation not routable at this boundary", ErrOperationPaused)
	}
	run.lastTime = request.RequestedAt
	entry := run.baseEntry(domain.JournalEntryTransition, decision.Target)
	if err := run.append(entry); err != nil {
		return err
	}
	if err := run.machine.ApplyCancellation(decision); err != nil {
		return fmt.Errorf("%w: %v", ErrJournalInvalid, err)
	}
	if decision.Target == domain.OperationCancelled {
		run.releaseLock()
		return ErrOperationCancelled
	}
	return run.compensate()
}

// compensate is WF-OPS-02 over the recorded claims: reverse order, only
// resources this operation observed absent before it acted, never the
// irreversible retention lock, and nothing at or before a crossed point of no
// return.
func (run *session) compensate() error {
	if run.lock.Generation == 0 {
		if err := run.acquireLock(); err != nil {
			return run.failCleanup("lock unavailable for compensation: " + err.Error())
		}
	}
	crossed := run.pointOfNoReturnCrossed()
	pointIndex := slices.IndexFunc(run.intents, func(intent bootstrap.StepIntent) bool {
		return intent.StepID == run.contract.PointOfNoReturn()
	})
	for index := len(run.intents) - 1; index >= 0; index-- {
		intent := run.intents[index]
		if run.preserveFromCompensation(intent, index, crossed, pointIndex) {
			continue
		}
		recorded := run.recordedCreations(intent.StepID)
		if len(recorded) == 0 || run.compensated(intent.StepID) {
			continue
		}
		if err := run.compensateStep(intent, recorded); err != nil {
			return err
		}
	}
	if err := run.verifyRollback(crossed, pointIndex); err != nil {
		return err
	}
	if err := run.transition(domain.OperationVerifiedRollback, nil); err != nil {
		return err
	}
	run.releaseLock()
	return fmt.Errorf("%w: rolled back to the recorded boundary", ErrOperationCancelled)
}

func (run *session) preserveFromCompensation(intent bootstrap.StepIntent, index int, crossed bool, pointIndex int) bool {
	if intent.PointOfNoReturn != bootstrap.PONRReversible || (crossed && index <= pointIndex) {
		return true
	}
	switch intent.Kind {
	case bootstrap.IntentBootstrapOwner, bootstrap.IntentBootstrapLock, bootstrap.IntentLockAdoption,
		bootstrap.IntentSeedControl, bootstrap.IntentLockContinuity, bootstrap.IntentLockRelease:
		return true
	}
	return intent.Kind == bootstrap.IntentControlBucket &&
		(crossed || run.stepDone("k4-seed-control") || run.lastOutcomeUnknown("k4-seed-control"))
}

// recordedCreations returns the desired resources this operation claimed as
// absent or partial before an attempt that may have mutated. A resource never
// claimed is never a compensation target; the adapter removes only its own
// recorded delta and never deletes a resource it did not create.
func (run *session) recordedCreations(stepID string) []bootstrap.DesiredResource {
	mayHaveMutated := false
	for _, entry := range run.entries {
		if entry.Kind == domain.JournalEntryStep && entry.Step.ID == stepID &&
			(entry.Step.MutationOccurred || entry.Step.Outcome == domain.StepUnknown) {
			mayHaveMutated = true
		}
	}
	if !mayHaveMutated {
		return nil
	}
	ids := make([]string, 0)
	for _, record := range run.claims {
		if record.Claim.StepID != stepID {
			continue
		}
		for _, id := range append(slices.Clone(record.Claim.AbsentResourceIDs), record.Claim.PartialResourceIDs...) {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	slices.Sort(ids)
	resources := make([]bootstrap.DesiredResource, 0, len(ids))
	for _, id := range ids {
		resources = append(resources, run.byID[id])
	}
	return resources
}

func (run *session) compensated(stepID string) bool {
	return run.stepDone(rollbackStepPrefix + stepID)
}

func (run *session) compensateStep(intent bootstrap.StepIntent, recorded []bootstrap.DesiredResource) error {
	rollbackIntent := intent
	rollbackIntent.StepID = rollbackStepPrefix + intent.StepID
	if claim, inFlight := run.unrecordedClaim(rollbackIntent.StepID); inFlight {
		observation, err := run.observeForCleanup(intent, recorded)
		if err != nil {
			return err
		}
		if run.compensationRestored(intent.StepID, observation, recorded) {
			return run.recordStep(rollbackIntent, claim.Attempt, domain.StepDone, true, claim.ClaimedAt, "classified rollback from rediscovery")
		}
		if err := run.recordStep(rollbackIntent, claim.Attempt, domain.StepUnknown, true, claim.ClaimedAt, "in-flight rollback requires another bounded attempt"); err != nil {
			return err
		}
	}
	attempt := run.attempts(rollbackIntent.StepID) + 1
	if attempt > intent.Retry.MaxAttempts {
		return run.failCleanup("compensation retry limit reached for " + intent.StepID)
	}
	credential, err := run.engine.deps.Credentials.VerifyHumanCredential(run.ctx, run.reviewed.Principal)
	if err != nil {
		return run.failCleanup("credential revalidation failed for compensation of " + intent.StepID)
	}
	observation, err := run.observeForCleanup(intent, recorded)
	if err != nil {
		return err
	}
	if run.compensationRestored(intent.StepID, observation, recorded) {
		return run.recordStep(rollbackIntent, attempt, domain.StepDone, false, observation.ObservedAt, "rollback state already restored exactly")
	}
	now, clockErr := run.currentTime()
	if clockErr != nil {
		return clockErr
	}
	claimRequest := StepClaim{
		OperationID: run.request.OperationID, StepID: rollbackIntent.StepID, Attempt: attempt,
		ObservationRevision: observation.Revision, ObservedAt: observation.ObservedAt, ClaimedAt: now,
	}
	claim, err := run.engine.deps.Store.ClaimStep(run.ctx, claimRequest)
	if err != nil || !exactClaimRecord(claim, claimRequest) {
		return run.failCleanup("durable compensation claim refused for " + intent.StepID)
	}
	harness, err := run.engine.deps.Store.ReadHarnessState(run.ctx)
	if err != nil {
		return run.failCleanup("harness state unreadable before compensation")
	}
	authorization, err := Authorize(AuthorizationRequest{
		Mode: GatewayCompensate, Plan: run.request.Plan, Approval: run.request.Approval, Intent: intent, Claim: claim,
		Observation: observation, Lock: run.lock, Credential: credential, Harness: harness.State, Expected: run.expected, Now: now,
	})
	if err != nil {
		return run.failCleanup("compensation authorization refused for " + intent.StepID + ": " + err.Error())
	}
	required, err := compensationPermissions(intent)
	if err != nil {
		return run.failCleanup("compensation permission catalogue refused for " + intent.StepID)
	}
	proofContext, cancelProof := context.WithTimeout(run.ctx, time.Duration(intent.TimeoutSeconds)*time.Second)
	evidence, err := run.engine.deps.Adapters.RollbackProver.ProveCompensation(proofContext, authorization, intent, recorded, slices.Clone(required))
	cancelProof()
	if err != nil {
		return run.failCleanup("compensation permission proof refused for " + intent.StepID)
	}
	freshObservation, err := run.observeForCleanup(intent, recorded)
	if err != nil {
		return err
	}
	if freshObservation.Revision != observation.Revision {
		return run.failCleanup("provider state changed during compensation permission proof for " + intent.StepID)
	}
	authorization, err = run.refreshAuthorization(GatewayCompensate, intent, claim, observation)
	if err != nil {
		return run.failCleanup("compensation authorization refresh refused for " + intent.StepID)
	}
	if err := validateCompensationPermissions(&evidence, run.reviewed, intent, authorization.Now, required); err != nil {
		return run.failCleanup("compensation permission proof refused for " + intent.StepID)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(run.ctx), time.Duration(intent.TimeoutSeconds)*time.Second)
	defer cancel()
	result, err := run.compensateAdapter(ctx, intent, authorization, recorded)
	if err != nil {
		journalOutcome := domain.StepUnknown
		mutation := true
		var failure *StepFailure
		if errors.As(err, &failure) && failure.Mutation == domain.MutationNotOccurred {
			journalOutcome = domain.StepFailed
			mutation = false
		}
		if recordErr := run.recordStep(rollbackIntent, attempt, journalOutcome, mutation, now, err.Error()); recordErr != nil {
			return recordErr
		}
		return run.failCleanup("compensation failed for " + intent.StepID)
	}
	verified, err := run.inspectCleanupObservation(intent, recorded)
	if err != nil {
		if recordErr := run.recordStep(rollbackIntent, attempt, domain.StepUnknown, true, now, "compensation result could not be verified"); recordErr != nil {
			return recordErr
		}
		return run.failCleanup("compensation result could not be verified for " + intent.StepID)
	}
	if !run.compensationRestored(intent.StepID, verified, recorded) {
		if recordErr := run.recordStep(rollbackIntent, attempt, domain.StepUnknown, true, now, "compensation did not restore the recorded state"); recordErr != nil {
			return recordErr
		}
		return run.failCleanup("compensation verification did not restore the recorded state for " + intent.StepID)
	}
	// Dispatch was reached only when the recorded baseline was not restored;
	// an exact restored post-observation therefore proves the attempt may have
	// mutated even if the compensator under-reports its result.
	return run.recordStep(rollbackIntent, attempt, domain.StepDone, true, now, result.Summary)
}

func (run *session) observeForCleanup(intent bootstrap.StepIntent, resources []bootstrap.DesiredResource) (StepObservation, error) {
	observation, err := run.inspectCleanupObservation(intent, resources)
	if err != nil {
		return StepObservation{}, run.failCleanup(err.Error())
	}
	return observation, nil
}

func (run *session) inspectCleanupObservation(intent bootstrap.StepIntent, resources []bootstrap.DesiredResource) (StepObservation, error) {
	observation, err := run.engine.deps.Observer.Describe(run.ctx, intent, resources)
	if err != nil {
		return StepObservation{}, errors.New("describe-before-compensate failed for " + intent.StepID)
	}
	now, clockErr := run.currentTime()
	if clockErr != nil {
		return StepObservation{}, clockErr
	}
	summary := classifyObservation(observation, resourceIDs(resources))
	if !freshAt(observation.ObservedAt, observation.ValidUntil, now) || !sha256Pattern.MatchString(observation.Revision) || summary.conflicting || summary.unknown {
		return StepObservation{}, errors.New("compensation observation was stale, conflicting, or incomplete for " + intent.StepID)
	}
	return observation, nil
}

func resourceIDs(resources []bootstrap.DesiredResource) []string {
	ids := make([]string, 0, len(resources))
	for _, resource := range resources {
		ids = append(ids, resource.ID)
	}
	return ids
}

// compensationRestored compares live state with the earliest state this
// operation durably claimed. An absent claim dominates later partial claims,
// preventing compensation from deleting a resource that predated the run.
func (run *session) compensationRestored(stepID string, observation StepObservation, resources []bootstrap.DesiredResource) bool {
	baseline := make(map[string]ResourceState)
	for _, record := range run.claims {
		if record.Claim.StepID != stepID {
			continue
		}
		for _, id := range record.Claim.PartialResourceIDs {
			if baseline[id] == "" {
				baseline[id] = ResourcePartial
			}
		}
		for _, id := range record.Claim.AbsentResourceIDs {
			baseline[id] = ResourceAbsent
		}
	}
	actual := make(map[string]ResourceState, len(observation.Resources))
	for _, item := range observation.Resources {
		if _, duplicate := actual[item.ResourceID]; duplicate {
			return false
		}
		actual[item.ResourceID] = item.State
	}
	for _, resource := range resources {
		if baseline[resource.ID] == "" || actual[resource.ID] != baseline[resource.ID] {
			return false
		}
	}
	return len(actual) == len(resources)
}

func (run *session) verifyRollback(crossed bool, pointIndex int) error {
	for index, intent := range run.intents {
		if run.preserveFromCompensation(intent, index, crossed, pointIndex) {
			continue
		}
		recorded := run.recordedCreations(intent.StepID)
		if len(recorded) == 0 {
			continue
		}
		observation, err := run.observeForCleanup(intent, recorded)
		if err != nil {
			return err
		}
		if !run.compensationRestored(intent.StepID, observation, recorded) {
			return run.failCleanup("final rollback verification failed for " + intent.StepID)
		}
	}
	return nil
}

func (run *session) failCleanup(reason string) error {
	reason = redact.Sanitize(reason).String()
	if run.machine.State() == domain.OperationRollback {
		if err := run.transition(domain.OperationFailedCleanup, nil); err != nil {
			return err
		}
	}
	run.releaseLock()
	return fmt.Errorf("%w: %s", ErrOperationFailed, reason)
}
