// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"time"
)

// Keep the same acquisition continuously observed during bounded provider work.
// Work must honor cancellation and retain its original response for journaling.
// This waits for work to stop before returning; it never releases or reacquires
// ownership, authorizes a mutation, retries work, or extends approval expiry.
func (b *DeploymentOwnership) duringWork(ctx context.Context, until time.Time, work func(context.Context) error) (OwnershipEvidence, error) {
	ticker := realManagerTicker{ticker: time.NewTicker(10 * time.Second)}
	return b.duringWorkWithTicker(ctx, until, work, ticker)
}

func (b *DeploymentOwnership) duringWorkWithTicker(ctx context.Context, until time.Time, work func(context.Context) error, ticker OwnershipTicker) (OwnershipEvidence, error) {
	fail := func() (OwnershipEvidence, error) {
		return OwnershipEvidence{}, invalidBootstrapRecord("deployment provider work incomplete; preserve evidence and investigate")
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
	callCtx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	evidence, err := b.Observe(callCtx)
	if err != nil {
		return fail()
	}
	previous := b.clock().UTC()
	if previous.Before(started) || !previous.Before(until) || !evidence.FreshAt(previous) || callCtx.Err() != nil {
		return fail()
	}
	window := func(at time.Time) time.Duration {
		end := evidence.ValidUntil()
		if until.Before(end) {
			end = until
		}
		return end.Sub(at)
	}
	// Independent cancellation remains active while a renewal blocks in the
	// provider. A stuck renewal must never let work outlive the previous proof.
	expiry := time.AfterFunc(window(previous), cancel)
	defer expiry.Stop()
	done := make(chan error, 1)
	go func() { done <- work(callCtx) }()
	stop := func() (OwnershipEvidence, error) { cancel(); <-done; return fail() }
	fresh := func() bool {
		now := b.clock().UTC()
		ok := callCtx.Err() == nil && !now.Before(previous) && now.Before(until) && evidence.FreshAt(now)
		previous = now
		return ok
	}
	observe := func() bool {
		if !fresh() {
			return false
		}
		renewalCtx, stopRenewal := context.WithTimeout(callCtx, window(previous))
		next, err := b.Observe(renewalCtx)
		stopRenewal()
		if err != nil || !fresh() || !next.FreshAt(previous) {
			return false
		}
		if !expiry.Stop() {
			return false
		}
		evidence = next
		expiry.Reset(window(previous))
		return true
	}
	for {
		select {
		case err := <-done:
			if err != nil || !observe() {
				return fail()
			}
			return evidence, nil
		case _, open := <-ticker.Chan():
			if !open || !observe() {
				return stop()
			}
		case <-callCtx.Done():
			return stop()
		}
	}
}
