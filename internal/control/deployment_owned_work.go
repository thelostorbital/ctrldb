// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Keep the same acquisition continuously observed during bounded provider work.
// Work must honor cancellation and retain its original response for journaling.
// This waits for work to stop before returning; it never releases or reacquires
// ownership, authorizes a mutation, retries work, or extends approval expiry.
// errOwnershipProofLapsed is the cause when the ownership watcher stops work
// because no renewed ownership proof was published before the last one expired
// (as opposed to the stage's own deadline). It still matches DeadlineExceeded.
var errOwnershipProofLapsed = fmt.Errorf("ownership proof lapsed during work: %w", context.DeadlineExceeded)

// OwnedWorkFailure is the fixed text of an ownership-supervised work failure
// (its stage and cause), or "" for any other error, which may carry provider
// text and is never echoed.
func OwnedWorkFailure(err error) string {
	const ownedWork = "deployment provider work incomplete at "
	if err == nil || !errors.Is(err, ErrInvalidBootstrapRecord) {
		return ""
	}
	if text := strings.TrimPrefix(err.Error(), ErrInvalidBootstrapRecord.Error()+": "); strings.HasPrefix(text, ownedWork) {
		return text
	}
	return ""
}

func (b *DeploymentOwnership) duringWork(ctx context.Context, until time.Time, work func(context.Context) error) (OwnershipEvidence, error) {
	ticker := realManagerTicker{ticker: time.NewTicker(10 * time.Second)}
	return b.duringWorkWithTicker(ctx, until, work, ticker)
}

func (b *DeploymentOwnership) duringWorkWithTicker(ctx context.Context, until time.Time, work func(context.Context) error, ticker OwnershipTicker) (OwnershipEvidence, error) {
	failureContext := ctx
	stage := "admission"
	fail := func() (OwnershipEvidence, error) {
		failure := invalidBootstrapRecord("deployment provider work incomplete at " + stage + "; preserve evidence and investigate")
		if failureContext != nil && failureContext.Err() != nil {
			cause := failureContext.Err()
			switch reason := context.Cause(failureContext); {
			case errors.Is(reason, errOwnershipProofLapsed):
				cause = reason
			case errors.Is(reason, context.DeadlineExceeded):
				cause = context.DeadlineExceeded
			}
			return OwnershipEvidence{}, fmt.Errorf("%w: %w", failure, cause)
		}
		return OwnershipEvidence{}, failure
	}
	if ticker == nil {
		return fail()
	}
	defer ticker.Stop()
	if b == nil || b.clock == nil || ctx == nil || ctx.Err() != nil || work == nil {
		return fail()
	}
	started := b.clock().UTC()
	if started.IsZero() || !started.Before(until) {
		return fail()
	}
	deadlineCtx, cancelDeadline := context.WithTimeout(ctx, until.Sub(started))
	defer cancelDeadline()
	callCtx, cancelCause := context.WithCancelCause(deadlineCtx)
	cancel := func() { cancelCause(context.Canceled) }
	defer cancel()
	failureContext = callCtx
	stage = "initial ownership observation"
	evidence, err := b.Observe(callCtx)
	if err != nil {
		return fail()
	}
	previous := b.clock().UTC()
	if previous.Before(started) || !previous.Before(until) || !evidence.FreshAt(previous) || callCtx.Err() != nil {
		return fail()
	}
	initialProof := evidence.SHA256()
	// Callback revalidation and this monitor share one continuously verified
	// proof chain. Its independent watcher cancels work without waiting on I/O.
	stopWatch := b.watchWorkOwnership(callCtx, cancelCause)
	defer stopWatch()
	done := make(chan error, 1)
	stage = "provider execution"
	go func() { done <- work(callCtx) }()
	stop := func() (OwnershipEvidence, error) { evidence, err := fail(); cancel(); <-done; return evidence, err }
	fresh := func() bool {
		// Load before reading the clock: the actor may publish a newer renewal
		// at any moment, which must not look newer than this reading.
		window := b.window.Load()
		now := b.clock().UTC()
		if window.freshAt(now) && window.evidence.ObservedAt().After(evidence.ObservedAt()) {
			evidence = window.evidence
		}
		ok := callCtx.Err() == nil && !now.Before(previous) && now.Before(until) && window.freshAt(now) && evidence.FreshAt(now)
		previous = now
		return ok
	}
	observe := func(previousProof string) bool {
		stage = "ownership freshness before renewal"
		if !fresh() {
			return false
		}
		stage = "ownership renewal"
		next, err := b.observeAfter(callCtx, previousProof)
		if err != nil {
			return false
		}
		stage = "ownership freshness after renewal"
		if !fresh() || !next.FreshAt(previous) {
			return false
		}
		evidence = next
		stage = "provider execution"
		return true
	}
	for {
		select {
		case err := <-done:
			stage = "provider callback"
			// Either the callback or the monitor may already have supplied a
			// newer actual proof during work. It must still pass every freshness
			// check; if neither did, observeAfter performs the final provider read.
			if err != nil || !observe(initialProof) {
				return fail()
			}
			return evidence, nil
		case _, open := <-ticker.Chan():
			if !open || !observe(evidence.SHA256()) {
				return stop()
			}
		case <-callCtx.Done():
			return stop()
		}
	}
}
