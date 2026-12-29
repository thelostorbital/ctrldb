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

// An automatic renewal may land between acquisition and binding. The
// snapshot is then that renewal, and the first observation reuses its
// verified evidence (GitHub macOS run 48029888533).
func TestDeploymentBindingAcceptsRenewalVerifiedBeforeSnapshot(t *testing.T) {
	o, store, clock := deploymentOptions(t)
	manager, err := acquireDeploymentOwnership(o)
	if err != nil {
		t.Fatal(err)
	}
	defer stopDeploymentManager(t, manager)
	clock.Advance(time.Second)
	renewed, err := manager.ObserveOwnership(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before := store.swaps
	binding, err := BindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record))
	if err != nil {
		t.Fatal("binding refused the actor's verified renewal", err)
	}
	if binding.last.SHA256() != renewed.SHA256() || store.swaps != before {
		t.Fatal("binding did not reuse the verified renewal", store.swaps, before)
	}
	clock.Advance(time.Second)
	if same, err := binding.Observe(context.Background()); err != nil || same.SHA256() != renewed.SHA256() {
		t.Fatal("bound renewal not reusable", err)
	}
	clock.Advance(OwnershipEvidenceReuse)
	next, err := binding.Observe(context.Background())
	if err != nil || next.SHA256() == renewed.SHA256() || next.Record().Client.HeartbeatSequence <= renewed.Record().Client.HeartbeatSequence {
		t.Fatal("binding did not progress past the reused renewal", err)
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
			if fault == "canceled" {
				// The caller's cancellation ends only its own call; the
				// binding renews and verifies again (live attempt 151).
				clock.Advance(OwnershipEvidenceReuse)
				before := store.swaps
				next, err := binding.Observe(context.Background())
				if err != nil || next.Record().AcquisitionID != original || !next.FreshAt(clock.Now()) || store.swaps <= before {
					t.Fatal("cancelled call ended the binding", err)
				}
				return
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

// waitForWindow polls the binding's published window until it holds evidence
// newer than after, or the deadline passes.
func waitForWindow(t *testing.T, b *DeploymentOwnership, after time.Time) OwnershipEvidence {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if w := b.window.Load(); w != nil && w.evidence.observedAt.After(after) {
			return w.evidence
		}
		time.Sleep(10 * time.Millisecond)
	}
	return OwnershipEvidence{}
}

// Live attempt 96 (2026-12-02): the actor kept renewing, but a binding only
// learned of renewals its own callers requested, so its window lapsed while
// a caller waited behind slow provider reads. Automatic heartbeats now extend
// a live window; they never revive a lapsed or lost one.
func TestDeploymentBindingFollowsAutomaticHeartbeats(t *testing.T) {
	t.Run("live window advances", func(t *testing.T) {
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
		first := binding.last
		clock.Advance(OwnershipEvidenceReuse + time.Second)
		before := store.swaps
		o.Ticker.(*controllableTicker).ticks <- clock.Now()
		renewed := waitForWindow(t, binding, first.ObservedAt())
		if renewed.SHA256() == "" || store.swaps <= before || renewed.Record().Client.HeartbeatSequence <= first.Record().Client.HeartbeatSequence {
			t.Fatal("automatic heartbeat did not advance the binding window")
		}
		// Past the first proof's expiry the binding still holds continuous,
		// verified ownership through the heartbeat, without another renewal.
		clock.Advance(first.ValidUntil().Sub(clock.Now()) + time.Second)
		before = store.swaps
		consumed, err := binding.observeAfter(context.Background(), first.SHA256())
		if err != nil || consumed.SHA256() != renewed.SHA256() || !consumed.FreshAt(clock.Now()) || store.swaps != before {
			t.Fatal("binding lost continuity across an automatic heartbeat", err)
		}
		if next, err := binding.Observe(context.Background()); err != nil || next.Record().AcquisitionID != first.Record().AcquisitionID {
			t.Fatal("public observation after heartbeat refused", err)
		}
	})
	for _, fault := range []string{"lapsed", "lost"} {
		t.Run(fault, func(t *testing.T) {
			o, _, clock := deploymentOptions(t)
			manager, err := acquireDeploymentOwnership(o)
			if err != nil {
				t.Fatal(err)
			}
			defer stopDeploymentManager(t, manager)
			binding, err := BindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record))
			if err != nil {
				t.Fatal(err)
			}
			first := binding.last
			switch fault {
			case "lapsed":
				clock.Advance(OwnershipEvidenceValidity + time.Second)
			case "lost":
				// A caller's cancellation no longer ends the binding (live
				// attempt 151); a failed continuity check does.
				// Exactly what every failed check does: lost, window cleared.
				binding.mu.Lock()
				binding.lost = true
				binding.publishWindow(OwnershipEvidence{}, time.Time{})
				binding.mu.Unlock()
				clock.Advance(OwnershipEvidenceReuse + time.Second)
			}
			o.Ticker.(*controllableTicker).ticks <- clock.Now()
			// The actor may answer one request before the tick's heartbeat;
			// the second is answered only after that heartbeat finished.
			for range 2 {
				if _, _, _, err := manager.Snapshot(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			if w := binding.window.Load(); w != nil && w.evidence.ObservedAt().After(first.ObservedAt()) {
				t.Fatal("heartbeat revived a lapsed or lost binding window")
			}
			if _, err := binding.Observe(context.Background()); err == nil {
				t.Fatal("binding resumed after a gap")
			}
		})
	}
}
