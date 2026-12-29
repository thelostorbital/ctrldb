// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// Attempt42 (2026-10-17) stopped at router cost admission because a custody
// refresh that began after the old custody expired returned without trying.
// A refresh is a complete fresh proof, so inside the held lease and approval
// it must renew custody even when the old custody has already lapsed.
func TestDeploymentLockPolicyCustodyRenewsExpiredCustodyWithinLease(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	f.store.refreshes = true
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err != nil {
		t.Fatal("acquire", err)
	}
	old := f.store.custodyUntil
	lease := *f.store.owned.Record.LeaseUntil
	*f.now = old.Add(time.Second)
	if !f.now.Before(lease) {
		t.Fatal("fixture lease ends before custody; test cannot model an expired custody inside the lease")
	}
	calls := f.gate.calls
	f.gate.access.validUntil = f.now.Add(2 * time.Minute)
	if err := f.store.preparePolicyCustody(context.Background()); err != nil {
		t.Fatal("expired custody was not renewed by a fresh full proof:", err)
	}
	if !f.store.custodyUntil.After(old) || f.store.refreshFailure != "" || f.gate.calls != calls+1 || f.store.failed {
		t.Fatal("refresh did not install fresh custody exactly once", f.store.custodyUntil, old, f.store.refreshFailure, f.gate.calls-calls)
	}
}

// Custody bounded by the held lease cannot be extended by a refresh (evidence
// lives longer than a lease); only a renewal moves it. A successful refresh
// whose bound is not later keeps the existing custody and admits policy work.
// policy-latency on 87c1d22/736fecf: "custody refresh: not extended" whenever
// no renewal landed between the refresh and the policy read.
func TestDeploymentLockPolicyCustodyAcceptsLeaseBoundRefresh(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	f.store.refreshes = true
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err != nil {
		t.Fatal("acquire", err)
	}
	old, receipt := f.store.custodyUntil, string(f.store.custodyReceipt)
	*f.now = old.Add(-f.store.custodyMargin())
	// The refresh proves access again, but only up to an earlier bound.
	f.gate.access.validUntil = old.Add(-time.Second)
	calls := f.gate.calls
	if err := f.store.preparePolicyCustody(context.Background()); err != nil {
		t.Fatal("successful lease-bound refresh refused policy work:", err)
	}
	// Custody is still inside the margin, so the final reuse check starts the
	// next background refresh; let it finish before reading shared state.
	f.store.mu.Lock()
	next := f.store.refreshDone
	f.store.mu.Unlock()
	if next != nil {
		<-next
	}
	if f.gate.calls < calls+1 || f.store.refreshFailure != "" || f.store.failed {
		t.Fatal("refresh did not run and succeed", f.gate.calls-calls, f.store.refreshFailure)
	}
	if !f.store.custodyUntil.Equal(old) || string(f.store.custodyReceipt) != receipt {
		t.Fatal("refresh shortened or replaced the later custody", f.store.custodyUntil, old)
	}
}

// Success alone does not admit policy work: a refresh that succeeds without a
// later bound leaves the existing custody, and custody at the floor is still
// refused with its fixed reason.
func TestDeploymentLockPolicyCustodyRefusesSuccessfulRefreshAtFloor(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err != nil {
		t.Fatal("acquire", err)
	}
	old := f.store.custodyUntil
	*f.now = old.Add(-f.store.custodyFloor())
	f.gate.access.validUntil = old.Add(-time.Second)
	calls := f.gate.calls
	err := f.store.preparePolicyCustody(context.Background())
	var refresh custodyRefreshError
	if !errors.As(err, &refresh) || refresh.reason != "refreshed custody not reusable" {
		t.Fatal("custody at the floor admitted policy work after a successful refresh:", err)
	}
	if f.gate.calls != calls+1 || f.store.refreshFailure != "" || f.store.failed || !f.store.custodyUntil.Equal(old) {
		t.Fatal("refresh did not succeed exactly once without changing custody", f.gate.calls-calls, f.store.refreshFailure, f.store.custodyUntil, old)
	}
}

// A write that ends the store (released or failed) cancels the background
// custody refresh and returns only after it ended. Race shard a1 on 089285e:
// a refresh outlived the released lock and called the provider after the
// operation had ended.
func TestDeploymentLockStoreEndingWriteStopsCustodyRefresh(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err != nil {
		t.Fatal("acquire", err)
	}
	*f.now = f.store.custodyUntil.Add(-f.store.custodyMargin())
	entered := make(chan context.Context, 1)
	f.gate.during = func(ctx context.Context) {
		entered <- ctx
		<-ctx.Done()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- f.store.preparePolicyCustody(ctx) }()
	var refreshCtx context.Context
	select {
	case refreshCtx = <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("custody refresh never started")
	}
	cancel()
	if err := <-result; err == nil {
		t.Fatal("canceled preparation accepted")
	}
	f.store.mu.Lock()
	done := f.store.refreshDone
	f.store.mu.Unlock()
	if done == nil || refreshCtx.Err() != nil {
		t.Fatal("custody refresh ended with its waiting caller")
	}
	// A record for another operation fails before any provider call.
	foreign := f.records[1]
	foreign.OperationID = "op-2222222222222222"
	written := make(chan error, 1)
	go func() {
		_, err := f.store.CompareAndSwap(context.Background(), 125, foreign)
		written <- err
	}()
	select {
	case err := <-written:
		if err == nil {
			t.Fatal("foreign lock record written")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ending write did not stop the custody refresh")
	}
	select {
	case <-done:
	default:
		t.Fatal("ending write returned before the custody refresh ended")
	}
	if !errors.Is(refreshCtx.Err(), context.Canceled) || !f.store.failed {
		t.Fatal("custody refresh not cancelled by the failed store")
	}
}

// A refresh still refuses once the held lease has ended, and reports a fixed
// reason instead of provider text.
func TestDeploymentLockPolicyCustodyRefusesAfterLeaseWithFixedReason(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	f.store.refreshes = true
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err != nil {
		t.Fatal("acquire", err)
	}
	*f.now = f.store.owned.Record.LeaseUntil.Add(time.Second)
	f.gate.access.validUntil = f.now.Add(2 * time.Minute)
	calls := f.gate.calls
	err := f.store.preparePolicyCustody(context.Background())
	var refresh custodyRefreshError
	if !errors.As(err, &refresh) || refresh.reason != "approval or lease expired" || !errors.Is(err, errDeploymentLockInsert) {
		t.Fatal("expired lease not refused with its fixed reason:", err)
	}
	if f.gate.calls != calls {
		t.Fatal("refresh ran the gate after the lease ended")
	}
}

// A refused full gate leaves the old custody in place and names the stage.
func TestDeploymentLockPolicyCustodyReportsRefusedGate(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	f.store.refreshes = true
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err != nil {
		t.Fatal("acquire", err)
	}
	old := f.store.custodyUntil
	*f.now = old.Add(-f.store.custodyFloor())
	f.gate.deny = true
	err := f.store.preparePolicyCustody(context.Background())
	var refresh custodyRefreshError
	if !errors.As(err, &refresh) || refresh.reason != "full gate" || !f.store.custodyUntil.Equal(old) {
		t.Fatal("refused gate not reported or custody changed:", err)
	}
	if err.Error() != errDeploymentLockInsert.Error() {
		t.Fatal("custody refresh error text is not the sanitized store error")
	}
}

// Every reason the store may report is accepted by the seed admission
// diagnostics allowlist, and nothing else is.
func TestCustodyRefreshReasonsMatchDiagnosticAllowlist(t *testing.T) {
	if len(custodyRefreshReasons) != len(control.CustodyRefreshDiagnosticReasons) {
		t.Fatal("reason lists differ in size")
	}
	for _, reason := range custodyRefreshReasons {
		if !control.CustodyRefreshDiagnosticReasons[reason] {
			t.Fatal("reason missing from diagnostics allowlist:", reason)
		}
	}
}

// A release runs its own full gate and the gate serves one call at a time, so
// it ends a running background refresh instead of waiting for it (up to a
// minute behind the Troubleshooter quota), and still releases.
func TestDeploymentLockReleaseAbandonsCustodyRefresh(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	f.store.refreshes = true
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err != nil {
		t.Fatal("acquire", err)
	}
	*f.now = f.now.Add(time.Second)
	if _, err := f.store.CompareAndSwap(context.Background(), 125, f.records[1]); err != nil {
		t.Fatal("renew", err)
	}
	entered := make(chan struct{})
	abandoned := make(chan bool, 1)
	var calls atomic.Int32
	f.gate.during = func(ctx context.Context) {
		if calls.Add(1) != 1 {
			return
		}
		close(entered)
		select {
		case <-ctx.Done():
			abandoned <- abandonedCustodyRefresh(ctx)
		case <-time.After(20 * time.Second):
			abandoned <- false
		}
	}
	// Put custody inside the margin instead of moving the clock: the fake
	// provider stamps its records with fixed times near the fixture's now.
	f.store.mu.Lock()
	f.store.custodyUntil = f.now.Add((f.store.custodyMargin() + f.store.custodyFloor()) / 2)
	reused := f.store.reusesCustody(context.Background(), *f.now)
	f.store.mu.Unlock()
	if !reused {
		t.Fatal("custody inside the margin was not reusable")
	}
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("background refresh did not start")
	}
	f.gate.allowRelease = true
	*f.now = f.now.Add(time.Second)
	if _, err := f.store.CompareAndSwap(context.Background(), 126, f.records[2]); err != nil {
		t.Fatal("release refused while a refresh was running:", err)
	}
	if !<-abandoned || !f.store.released || f.store.failed || f.store.refreshing {
		t.Fatal("release did not end the running refresh cleanly", f.store.released, f.store.failed, f.store.refreshing)
	}
}

// Only the store's own abandonment leaves the gate usable; any other ended
// call still refuses every later one.
func TestReleasedStorageGateSurvivesOnlyAbandonedRefresh(t *testing.T) {
	c, a, _, _ := currentDeploymentLockFixture(t, "absent")
	for cause, failed := range map[error]bool{errCustodyRefreshAbandoned: false, errors.New("other"): true} {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)
		s := &releasedDeploymentStorage{read: c, approval: a}
		if _, _, _, err := s.RevalidateLockStore(ctx, a, nil, nil); err == nil || s.failed != failed || (s.refusal != "") != failed {
			t.Fatal("wrong gate state after an ended call", cause, err, s.failed, s.refusal)
		}
	}
}
