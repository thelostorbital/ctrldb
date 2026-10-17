// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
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
