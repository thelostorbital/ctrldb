// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cleanup

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/redact"
)

var ErrWipeExecution = errors.New("test wipe execution failed")

// Journal is the minimal durable-record surface the wipe needs. Every method
// is create-only; the M1-05 control store adapter implements it without
// exposing deletion. Until that adapter lands, tests use an in-memory value.
type Journal interface {
	RecordPlan(ctx context.Context, record WipeRecordV1) error
	RecordDeletion(ctx context.Context, record DeletionRecordV1) error
}

// Deleter executes one sealed deletion. The provider adapter must refuse an
// unsealed deletion and must not expose any other delete surface.
type Deleter interface {
	// Delete returns nil only after the exact observed resource is absent. An
	// accepted asynchronous provider operation is not a successful deletion.
	Delete(ctx context.Context, deletion Deletion) error
}

// DeletionOutcome is the typed, redacted result of one attempted deletion.
type DeletionOutcome struct {
	Sequence            int
	Capability          isolation.CleanupCapability
	Identity            isolation.ResourceIdentity
	Attempt             uint32
	Status              DeletionStatus
	MutationObservation domain.MutationObservation
	Failure             redact.Text
}

// WipeResult is the typed, redacted outcome of one execution. Counts and
// identities are safe to log; failures are sanitized at construction.
type WipeResult struct {
	Mode              string
	ProjectID         string
	RunNumber         uint64
	Disposition       Disposition
	InventoryRevision string
	RecordIntegrity   string
	Planned           int
	Deleted           int
	Failed            int
	Retained          int
	Deferred          int
	Protected         int
	StartedAt         time.Time
	EndedAt           time.Time
	Deletions         []DeletionOutcome
}

// Execute records the plan, then issues each sealed deletion in order,
// recording it before and after the provider call. It stops at the first
// failure so the next run converges from freshly observed state.
func Execute(ctx context.Context, plan WipePlan, journal Journal, deleter Deleter, clock func() time.Time) (WipeResult, error) {
	if ctx == nil || journal == nil || deleter == nil || clock == nil {
		return WipeResult{}, inputError("execution", "requires context, journal, deleter, and clock")
	}
	record, err := plan.Record()
	if err != nil {
		return WipeResult{}, err
	}
	gate := executionGate{clock: clock, previous: plan.Selection.Now, validUntil: plan.Selection.InventoryValidUntil}
	startedAt, err := gate.authorize()
	if err != nil {
		return WipeResult{}, err
	}
	result := WipeResult{
		Mode: plan.Mode, ProjectID: plan.ProjectID, RunNumber: plan.RunNumber, Disposition: plan.Disposition,
		InventoryRevision: plan.Selection.InventoryRevision, RecordIntegrity: record.IntegritySHA256,
		Planned: len(plan.Selection.Deletions), Retained: len(plan.Selection.Retained),
		Deferred: len(plan.Selection.Deferred), Protected: len(plan.Selection.Protected), StartedAt: startedAt,
	}
	if err := journal.RecordPlan(ctx, record); err != nil {
		result.EndedAt = clock().UTC()
		return result, fmt.Errorf("%w: plan record was not persisted", ErrWipeExecution)
	}
	if plan.Disposition != DispositionDelete {
		result.EndedAt = clock().UTC()
		return result, nil
	}
	for _, deletion := range plan.Selection.Deletions {
		outcome, err := executeDeletion(ctx, record.IntegritySHA256, deletion, journal, deleter, &gate)
		result.Deletions = append(result.Deletions, outcome)
		if err != nil {
			result.Failed++
			result.EndedAt = clock().UTC()
			return result, err
		}
		result.Deleted++
	}
	result.EndedAt = clock().UTC()
	return result, nil
}

type executionGate struct {
	clock      func() time.Time
	previous   time.Time
	validUntil time.Time
}

func (gate *executionGate) authorize() (time.Time, error) {
	now, err := gate.observe()
	if err != nil || !gate.validUntil.After(gate.previous) || !now.Before(gate.validUntil) {
		return time.Time{}, inputError("execution.inventoryWindow", "must remain fresh and monotonic at every mutation boundary")
	}
	return now, nil
}

func (gate *executionGate) observe() (time.Time, error) {
	now := gate.clock()
	if err := validateNow(now); err != nil || now.Before(gate.previous) {
		return time.Time{}, inputError("execution.clock", "must remain UTC and monotonic")
	}
	gate.previous = now
	return now, nil
}

func executeDeletion(ctx context.Context, planIntegrity string, deletion Deletion, journal Journal, deleter Deleter, gate *executionGate) (DeletionOutcome, error) {
	outcome := DeletionOutcome{
		Sequence: deletion.Sequence, Capability: deletion.Capability, Identity: deletion.Identity,
		Attempt: deletion.Attempt, Status: DeletionFailed, Failure: redact.Sanitize(""),
	}
	if !deletion.Sealed() {
		outcome.Failure = redact.Sanitize("deletion is not sealed")
		return outcome, fmt.Errorf("%w: unsealed deletion", ErrWipeExecution)
	}
	if ctx.Err() != nil {
		outcome.Failure = redact.Sanitize("execution canceled before issue")
		return outcome, fmt.Errorf("%w: canceled", ErrWipeExecution)
	}
	issuedAt, err := gate.authorize()
	if err != nil {
		outcome.Failure = redact.Sanitize("inventory window is no longer fresh")
		return outcome, fmt.Errorf("%w: inventory window expired before deletion intent", ErrWipeExecution)
	}
	issued, err := sealDeletionRecord(DeletionRecordV1{
		PlanIntegrity: planIntegrity, Deletion: plannedDeletion(deletion), Status: DeletionIssued,
		MutationObservation: domain.MutationNotOccurred, IssuedAt: issuedAt, Failure: redact.Sanitize(""),
	})
	if err != nil {
		return outcome, err
	}
	if err := journal.RecordDeletion(ctx, issued); err != nil {
		outcome.Failure = redact.Sanitize("deletion intent was not persisted")
		return outcome, fmt.Errorf("%w: deletion intent was not persisted", ErrWipeExecution)
	}
	if _, err := gate.authorize(); err != nil {
		outcome.Failure = redact.Sanitize("inventory window is no longer fresh")
		return outcome, fmt.Errorf("%w: inventory window expired before provider deletion", ErrWipeExecution)
	}
	deleteErr := deleter.Delete(ctx, deletion)
	completedAt, clockErr := gate.observe()
	if clockErr != nil {
		outcome.Failure = redact.Sanitize("execution clock regressed after provider deletion")
		return outcome, fmt.Errorf("%w: deletion outcome time is invalid", ErrWipeExecution)
	}
	final := issued
	final.CompletedAt = &completedAt
	if deleteErr != nil {
		final.Status = DeletionFailed
		final.MutationObservation = deletionMutationObservation(deleteErr)
		final.Failure = redact.Sanitize(deleteErr.Error())
		outcome.Failure = final.Failure
	} else {
		final.Status = DeletionDeleted
		final.MutationObservation = domain.MutationOccurred
		outcome.Status = DeletionDeleted
	}
	outcome.MutationObservation = final.MutationObservation
	final, err = sealDeletionRecord(final)
	if err != nil {
		return outcome, err
	}
	if err := journal.RecordDeletion(ctx, final); err != nil {
		outcome.Status = DeletionFailed
		outcome.Failure = redact.Sanitize("deletion outcome was not persisted")
		return outcome, fmt.Errorf("%w: deletion outcome was not persisted", ErrWipeExecution)
	}
	if deleteErr != nil {
		return outcome, fmt.Errorf("%w: deletion %d failed", ErrWipeExecution, deletion.Sequence)
	}
	return outcome, nil
}

func deletionMutationObservation(err error) domain.MutationObservation {
	var reporter interface {
		Mutation() domain.MutationObservation
	}
	if errors.As(err, &reporter) && reporter.Mutation().Valid() {
		return reporter.Mutation()
	}
	return domain.MutationUnknown
}
