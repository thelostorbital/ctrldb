// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type ownedWorkResult struct {
	e   OwnershipEvidence
	err error
}

func TestDeploymentOwnedWorkMaintainsOneAcquisitionAcrossLongPreparation(t *testing.T) {
	o, store, clock := deploymentOptions(t)
	manager, err := acquireDeploymentOwnership(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopDeploymentManager(t, manager) })
	owner, err := bindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record), clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	ticker := &controllableTicker{ticks: make(chan time.Time, 1), stopped: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, release, exited := make(chan struct{}), make(chan struct{}), make(chan struct{})
	result := make(chan ownedWorkResult, 1)
	var calls atomic.Int32
	// Three renewal ticks past the reuse bound must fit before the deadline.
	until := clock.Now().Add(4 * OwnershipEvidenceReuse)
	before := store.swaps
	go func() {
		e, err := owner.duringWorkWithTicker(ctx, until, func(workCtx context.Context) error {
			calls.Add(1)
			close(started)
			defer close(exited)
			select {
			case <-release:
				return nil
			case <-workCtx.Done():
				return workCtx.Err()
			}
		}, ticker)
		result <- ownedWorkResult{e, err}
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("work not started")
	}
	owner.mu.Lock()
	acquisition := owner.original.Record.AcquisitionID
	owner.mu.Unlock()
	// Each tick is past the reuse bound, so each observation renews.
	for range 3 {
		at := clock.Advance(OwnershipEvidenceReuse)
		ticker.ticks <- at
		deadline := time.Now().Add(2 * time.Second)
		for {
			owner.mu.Lock()
			observed, lost := owner.last.ObservedAt(), owner.lost
			owner.mu.Unlock()
			if lost {
				t.Fatal("ownership lost during timely refresh")
			}
			if !observed.Before(at) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("refresh did not finish")
			}
			time.Sleep(time.Millisecond)
		}
	}
	close(release)
	var got ownedWorkResult
	select {
	case got = <-result:
	case <-time.After(2 * time.Second):
		t.Fatal("work did not stop")
	}
	if got.err != nil || !got.e.FreshAt(clock.Now()) || got.e.Record().AcquisitionID != acquisition || calls.Load() != 1 || store.creates != 1 {
		t.Fatal("ownership continuity failed", got.err)
	}
	if store.swaps != before+3 {
		t.Fatal("completion renewed again after the monitor supplied a fresh proof", store.swaps-before)
	}
	select {
	case <-exited:
	default:
		t.Fatal("returned before work stopped")
	}
	select {
	case <-ticker.stopped:
	default:
		t.Fatal("ticker leaked")
	}
	current, err := store.ReadExact(context.Background())
	if err != nil || current.Record.State != LockStateHeld {
		t.Fatal("work released lock", err)
	}
}

func TestDeploymentOwnedWorkCancelsAndJoinsOnVerificationFailure(t *testing.T) {
	for _, fault := range []string{"gap", "backward", "renewal failure", "approval expiry", "closed ticker", "caller cancellation", "wall deadline", "work failure"} {
		t.Run(fault, func(t *testing.T) {
			o, store, clock := deploymentOptions(t)
			var deny atomic.Bool
			store.afterWrite = func(*BootstrapLockHandleV2) error {
				if deny.Load() {
					return errors.New("SYNTHETIC_SECRET")
				}
				return nil
			}
			manager, err := acquireDeploymentOwnership(o)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { stopDeploymentManager(t, manager) })
			owner, err := bindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record), clock.Now)
			if err != nil {
				t.Fatal(err)
			}
			clock.Advance(time.Second)
			ticker := &controllableTicker{ticks: make(chan time.Time, 1), stopped: make(chan struct{})}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			until := clock.Now().Add(time.Minute)
			if fault == "wall deadline" {
				until = clock.Now().Add(100 * time.Millisecond)
			}
			started, exited := make(chan struct{}), make(chan struct{})
			result := make(chan ownedWorkResult, 1)
			go func() {
				e, err := owner.duringWorkWithTicker(ctx, until, func(workCtx context.Context) error {
					close(started)
					defer close(exited)
					if fault == "work failure" {
						return errors.New("SYNTHETIC_SECRET")
					}
					<-workCtx.Done()
					return workCtx.Err()
				}, ticker)
				result <- ownedWorkResult{e, err}
			}()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("work not started")
			}
			switch fault {
			case "gap":
				ticker.ticks <- clock.Advance(OwnershipEvidenceValidity + time.Second)
			case "backward":
				ticker.ticks <- clock.Advance(-time.Second)
			case "renewal failure":
				deny.Store(true)
				ticker.ticks <- clock.Advance(OwnershipEvidenceReuse)
			case "approval expiry":
				ticker.ticks <- clock.Advance(time.Minute)
			case "closed ticker":
				close(ticker.ticks)
			case "caller cancellation":
				cancel()
			}
			var got ownedWorkResult
			select {
			case got = <-result:
			case <-time.After(2 * time.Second):
				t.Fatal("failed work not joined")
			}
			if fault == "wall deadline" && !errors.Is(got.err, context.DeadlineExceeded) {
				t.Fatal("lost deadline cause", got.err)
			}
			if fault == "caller cancellation" && !errors.Is(got.err, context.Canceled) {
				t.Fatal("lost cancellation cause", got.err)
			}
			if got.err == nil || got.e.SHA256() != "" || strings.Contains(got.err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("failure promoted or leaked", got.err)
			}
			select {
			case <-exited:
			default:
				t.Fatal("work still active")
			}
			if store.creates != 1 {
				t.Fatal("ownership reacquired")
			}
		})
	}
}

func TestDeploymentOwnedWorkInvalidAdmissionDoesNotStartWork(t *testing.T) {
	var owner *DeploymentOwnership
	called := false
	if _, err := owner.duringWork(context.Background(), time.Now().Add(time.Second), func(context.Context) error { called = true; return nil }); err == nil || called {
		t.Fatal("invalid owner admitted")
	}
}

func TestDeploymentOwnedWorkObservesCompletionWithoutInterveningProof(t *testing.T) {
	o, store, clock := deploymentOptions(t)
	manager, err := acquireDeploymentOwnership(o)
	if err != nil {
		t.Fatal(err)
	}
	defer stopDeploymentManager(t, manager)
	owner, err := bindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record), clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	before := store.swaps
	ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
	// Quick work completes inside the newest verified renewal.
	result, err := owner.duringWorkWithTicker(context.Background(), clock.Now().Add(time.Minute), func(context.Context) error { return nil }, ticker)
	if err != nil || !result.FreshAt(clock.Now()) || store.swaps != before {
		t.Fatal("quick completion did not reuse the recent renewal", err, store.swaps-before)
	}
	// Longer work needs a new provider observation at completion.
	result, err = owner.duringWorkWithTicker(context.Background(), clock.Now().Add(2*OwnershipEvidenceReuse), func(context.Context) error {
		clock.Advance(OwnershipEvidenceReuse)
		return nil
	}, ticker)
	if err != nil || !result.FreshAt(clock.Now()) || store.swaps != before+1 {
		t.Fatal("completion skipped the required provider observation", err, store.swaps-before)
	}
}

func TestDeploymentOwnedWorkCancelsWhileRenewalIsBlocked(t *testing.T) {
	saved := ownershipEvidenceLifetime
	ownershipEvidenceLifetime = OwnershipEvidenceReuse + 10*time.Second
	t.Cleanup(func() { ownershipEvidenceLifetime = saved })
	o, store, clock := deploymentOptions(t)
	var block atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	store.afterWrite = func(*BootstrapLockHandleV2) error {
		if block.Swap(false) {
			close(entered)
			<-release
		}
		return nil
	}
	manager, err := acquireDeploymentOwnership(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopDeploymentManager(t, manager) })
	owner, err := bindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record), clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer close(release)
	ticker := &controllableTicker{ticks: make(chan time.Time, 1), stopped: make(chan struct{})}
	started, exited := make(chan struct{}), make(chan struct{})
	result := make(chan ownedWorkResult, 1)
	go func() {
		e, err := owner.duringWorkWithTicker(ctx, clock.Now().Add(2*time.Minute), func(workCtx context.Context) error {
			close(started)
			<-workCtx.Done()
			close(exited)
			return workCtx.Err()
		}, ticker)
		result <- ownedWorkResult{e, err}
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("work not started")
	}
	block.Store(true)
	// Past the reuse bound, so the monitor's observation must renew.
	ticker.ticks <- clock.Advance(OwnershipEvidenceReuse)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("renewal not blocked")
	}
	// The provider ignores cancellation here. Work must still stop within the
	// old proof's window (shortened to ten seconds past the reuse bound here),
	// before the approval deadline.
	select {
	case <-exited:
	case <-time.After(ownershipEvidenceLifetime + 5*time.Second):
		t.Fatal("blocked renewal extended ownership")
	}
	select {
	case got := <-result:
		if !errors.Is(got.err, context.DeadlineExceeded) || got.e.SHA256() != "" {
			t.Fatal("blocked renewal admitted work or lost expiry cause", got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("work not joined")
	}
}

func TestDeploymentOwnedWorkAcceptsContinuousCallbackObservations(t *testing.T) {
	o, store, clock := deploymentOptions(t)
	manager, err := acquireDeploymentOwnership(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopDeploymentManager(t, manager) })
	owner, err := bindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record), clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
	until := clock.Now().Add(2 * time.Minute)
	before := store.swaps
	result, err := owner.duringWorkWithTicker(context.Background(), until, func(ctx context.Context) error {
		// Model provider revalidation obtaining successive original-acquisition
		// proofs while the separate work-monitor goroutine has not been scheduled.
		// Every real provider observation must still finish within the prior proof.
		for range 4 {
			clock.Advance(20 * time.Second)
			if _, err := owner.Observe(ctx); err != nil {
				return err
			}
		}
		return nil
	}, ticker)
	if err != nil || !result.FreshAt(clock.Now()) || store.creates != 1 {
		t.Fatal("continuous same-acquisition proof chain was ignored", err)
	}
	// The callback's observations renew once past the reuse bound; completion
	// reuses that newer proof instead of renewing again.
	if store.swaps != before+1 {
		t.Fatal("completion redundantly renewed after the callback supplied a fresh proof", store.swaps-before)
	}
}
