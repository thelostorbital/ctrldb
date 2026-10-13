// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"strings"
	"testing"
	"time"
)

func deploymentScope(r LockRecordV2) DeploymentOwnershipScope {
	return DeploymentOwnershipScope{r.Holder.Account, r.Project, r.Environment, r.OperationID, r.PlanDocumentSHA256, r.EnvelopeSHA256}
}

func TestDeploymentBindingMonitorConsumesOnlyFreshActualObservation(t *testing.T) {
	o, store, clock := deploymentOptions(t)
	manager, err := acquireDeploymentOwnership(o)
	if err != nil {
		t.Fatal(err)
	}
	defer stopDeploymentManager(t, manager)
	binding, err := BindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record))
	if err != nil {
		t.Fatal(err)
	}
	old := binding.last
	clock.Advance(time.Second)
	actual, err := binding.Observe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before := store.swaps
	consumed, err := binding.observeAfter(context.Background(), old.SHA256())
	if err != nil || consumed.SHA256() != actual.SHA256() || consumed.ObservedAt() != actual.ObservedAt() || consumed.ValidUntil() != actual.ValidUntil() || store.swaps != before {
		t.Fatal("monitor changed or renewed an already verified observation", err)
	}
	// Inside the reuse bound a public observation returns the same verified
	// renewal; past it, it must renew at the provider.
	clock.Advance(time.Second)
	if same, err := binding.Observe(context.Background()); err != nil || same.SHA256() != actual.SHA256() || store.swaps != before {
		t.Fatal("recent verified renewal not reused", err)
	}
	clock.Advance(OwnershipEvidenceReuse)
	next, err := binding.Observe(context.Background())
	if err != nil || next.SHA256() == actual.SHA256() || store.swaps <= before {
		t.Fatal("public observation skipped provider renewal", err)
	}
	before = store.swaps
	clock.Advance(OwnershipEvidenceValidity + time.Second)
	if expired, err := binding.observeAfter(context.Background(), old.SHA256()); err == nil || expired.SHA256() != "" || store.swaps != before {
		t.Fatal("monitor reused an expired newer observation", err)
	}
}

func TestDeploymentBindingRejectsWrongScopeBeforeRenewal(t *testing.T) {
	for _, fault := range []string{"account", "project", "environment", "operation", "plan", "envelope", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			o, store, _ := deploymentOptions(t)
			manager, err := acquireDeploymentOwnership(o)
			if err != nil {
				t.Fatal(err)
			}
			defer stopDeploymentManager(t, manager)
			scope := deploymentScope(o.Record)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "account":
				scope.Account = "other@example.invalid"
			case "project":
				scope.Project = "other-project"
			case "environment":
				scope.Environment = "other"
			case "operation":
				scope.OperationID = "op-ffffffffffffffff"
			case "plan":
				scope.PlanSHA256 = strings.Repeat("f", 64)
			case "envelope":
				scope.EnvelopeSHA256 = strings.Repeat("f", 64)
			case "canceled":
				cancel()
			}
			before := store.swaps
			if binding, err := BindDeploymentOwnership(ctx, manager, scope); err == nil || binding != nil {
				t.Fatal("wrong actor scope bound")
			}
			if store.swaps != before {
				t.Fatal("invalid scope renewed ownership")
			}
		})
	}
	// A live harness actor must never stand in for production ownership.
	manager, store, now := evidenceManager(t, "")
	snapshot, _, _, err := manager.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if binding, err := bindDeploymentOwnership(context.Background(), manager, deploymentScope(snapshot.Record), func() time.Time { return now }); err == nil || binding != nil || store.swaps != 0 {
		t.Fatal("harness ownership bound for production")
	}
}
func TestDeploymentBindingKeepsOriginalActorAndRefusesGaps(t *testing.T) {
	for _, fault := range []string{"valid", "expired", "clock-regressed", "canceled", "stopped", "provider-drift"} {
		t.Run(fault, func(t *testing.T) {
			o, store, clock := deploymentOptions(t)
			manager, err := acquireDeploymentOwnership(o)
			if err != nil {
				t.Fatal(err)
			}
			defer stopDeploymentManager(t, manager)
			binding, err := BindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record))
			if err != nil {
				t.Fatal(err)
			}
			original := binding.last.Record().AcquisitionID
			clock.Advance(time.Second)
			// Automatic owner heartbeats may legitimately occur between observations.
			if _, err := manager.RenewNow(context.Background()); err != nil {
				t.Fatal(err)
			}
			clock.Advance(time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "expired":
				clock.Advance(OwnershipEvidenceValidity)
			case "clock-regressed":
				clock.Advance(-3 * time.Second)
			case "canceled":
				cancel()
			case "stopped":
				stopDeploymentManager(t, manager)
			case "provider-drift":
				store.afterWrite = func(h *BootstrapLockHandleV2) error { h.Descriptor.Generation++; return nil }
			}
			evidence, err := binding.Observe(ctx)
			if fault == "valid" {
				if err != nil || evidence.Record().AcquisitionID != original || !evidence.FreshAt(clock.Now()) {
					t.Fatal("continuous actor refused", err)
				}
				copy := evidence.Record()
				copy.Holder.SessionID = strings.Repeat("f", 32)
				clock.Advance(time.Second)
				next, err := binding.Observe(ctx)
				if err != nil || next.Record().Holder.SessionID == copy.Holder.SessionID {
					t.Fatal("returned evidence changed binding", err)
				}
				return
			}
			if err == nil || evidence.SHA256() != "" {
				t.Fatal("invalid continuity accepted")
			}
			before := store.swaps
			clock.Advance(time.Second)
			if _, err := binding.Observe(context.Background()); err == nil || store.swaps != before {
				t.Fatal("failed binding resumed or renewed")
			}
			held, err := store.ReadExact(context.Background())
			if err != nil || held.Record.State != LockStateHeld {
				t.Fatal("binding failure released lock", err)
			}
		})
	}
}
