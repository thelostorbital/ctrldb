// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"time"
)

// Immutable publication of an already verified proof, not a new observation.
// The wall deadline retains the proof's remaining lifetime even with a fixed
// or rolled-back provider clock. Publication never renews its timestamps.
// Readers cannot wait on the provider/binding mutex to enforce cancellation.
type deploymentOwnershipWindow struct {
	evidence   OwnershipEvidence
	wallExpiry time.Time
	changed    chan struct{}
}

func (w *deploymentOwnershipWindow) freshAt(at time.Time) bool {
	return w != nil && w.evidence.FreshAt(at) && time.Now().Before(w.wallExpiry)
}

// Called only while holding b.mu, after exact provider readback and uninterrupted
// original-acquisition checks, or to invalidate the binding on a known failure.
func (b *DeploymentOwnership) publishWindow(e OwnershipEvidence, at time.Time) {
	next := &deploymentOwnershipWindow{evidence: e, changed: make(chan struct{})}
	if e.FreshAt(at) {
		next.wallExpiry = time.Now().Add(e.ValidUntil().Sub(at))
	}
	previous := b.window.Swap(next)
	if previous != nil {
		close(previous.changed)
	}
}

// Monitor the shared chain of actual provider observations. This watcher does
// no I/O and remains responsive even if a renewal or callback holds b.mu. A new
// proof can replace the deadline only after the binding proved continuity.
func (b *DeploymentOwnership) watchWorkOwnership(ctx context.Context, cancel context.CancelCauseFunc) func() {
	watchCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			window := b.window.Load()
			if !window.freshAt(b.clock().UTC()) {
				cancel(context.DeadlineExceeded)
				return
			}
			timer := time.NewTimer(time.Until(window.wallExpiry))
			select {
			case <-watchCtx.Done():
				timer.Stop()
				return
			case <-window.changed:
				timer.Stop()
			case <-timer.C:
			}
		}
	}()
	return func() { stop(); <-done }
}
