// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

type deploymentLockProbe struct {
	EnvironmentLockStore
	creates, swaps int
	afterWrite     func(*BootstrapLockHandleV2) error
}

func (s *deploymentLockProbe) CreateHeld(ctx context.Context, r LockRecordV2) (BootstrapLockHandleV2, error) {
	s.creates++
	h, err := s.EnvironmentLockStore.CreateHeld(ctx, r)
	if err == nil && s.afterWrite != nil {
		err = s.afterWrite(&h)
	}
	return h, err
}
func (s *deploymentLockProbe) CompareAndSwap(ctx context.Context, g uint64, r LockRecordV2) (BootstrapLockHandleV2, error) {
	s.swaps++
	h, err := s.EnvironmentLockStore.CompareAndSwap(ctx, g, r)
	if err == nil && s.afterWrite != nil {
		err = s.afterWrite(&h)
	}
	return h, err
}
func deploymentOptions(t *testing.T) (deploymentOwnershipOptions, *deploymentLockProbe, *coordinatorClock) {
	t.Helper()
	record := fixtureHeldLockV2(t)
	record.WorkflowID = domain.ProvisioningWorkflowID
	record, _, err := SealLockRecordV2(record)
	if err != nil {
		t.Fatal(err)
	}
	clock := &coordinatorClock{now: record.AcquiredAt.Add(time.Second)}
	store, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(clock.Now), record.Environment)
	if err != nil {
		t.Fatal(err)
	}
	probe := &deploymentLockProbe{EnvironmentLockStore: store}
	return deploymentOwnershipOptions{Context: context.Background(), Directory: fixtureStateDirectory(t), Record: record, Store: probe, Clock: clock.Now, Ticker: &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}}, probe, clock
}
func stopDeploymentManager(t *testing.T, m *OwnershipManager) {
	t.Helper()
	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestDeploymentOwnershipStartsOnlyFromConditionalAcquisition(t *testing.T) {
	for _, previous := range []string{"absent", "released"} {
		t.Run(previous, func(t *testing.T) {
			o, store, clock := deploymentOptions(t)
			if previous == "released" {
				held, err := store.EnvironmentLockStore.CreateHeld(o.Context, o.Record)
				if err != nil {
					t.Fatal(err)
				}
				released, err := ReleasedLockRecordV2(held.Record, held.Record.CLIVersion)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = store.EnvironmentLockStore.CompareAndSwap(o.Context, held.Descriptor.Generation, released); err != nil {
					t.Fatal(err)
				}
			}
			manager, err := acquireDeploymentOwnership(o)
			if err != nil {
				t.Fatal(err)
			}
			defer stopDeploymentManager(t, manager)
			first, _, mode, err := manager.Snapshot(o.Context)
			if err != nil || mode != string(ownershipLockV2) || first.Record.WorkflowID != domain.ProvisioningWorkflowID || first.Record.AcquisitionID == o.Record.AcquisitionID {
				t.Fatal("deployment not owned", err)
			}
			for _, prefix := range []string{"deployment-ownership-", "deployment-owned-"} {
				raw, err := readPrivateFile(filepath.Join(o.Directory.path, prefix+o.Record.OperationID+".json"), 128<<10)
				if err != nil || len(raw) == 0 {
					t.Fatal("durable acquisition evidence absent", err)
				}
			}
			second := o
			second.Directory = fixtureStateDirectory(t)
			if _, err := acquireDeploymentOwnership(second); err == nil {
				t.Fatal("second operator admitted")
			}
			clock.Advance(time.Second)
			evidence, err := manager.ObserveOwnership(o.Context)
			if err != nil || !evidence.FreshAt(clock.Now()) || evidence.Record().AcquisitionID != first.Record.AcquisitionID {
				t.Fatal("production observation failed", err)
			}
			// Local stop does not erase the ownership record or release the cloud lock.
			stopDeploymentManager(t, manager)
			h, err := store.ReadExact(o.Context)
			if err != nil || h.Record.State != LockStateHeld {
				t.Fatal("stop released cloud lock", err)
			}
			if _, err := acquireDeploymentOwnership(o); err == nil {
				t.Fatal("saved actor adopted")
			}
		})
	}
}

func TestDeploymentOwnershipRejectsInvalidAdmissionWithoutWrites(t *testing.T) {
	for _, mode := range []string{"tampered", "harness", "expired", "future", "old attempt", "renewal", "canceled", "intent exists", "directory mode"} {
		t.Run(mode, func(t *testing.T) {
			o, store, clock := deploymentOptions(t)
			switch mode {
			case "tampered":
				o.Record.PlanDocumentSHA256 = ""
			case "harness":
				o.Record = fixtureHeldLockV2(t)
			case "expired":
				clock.Advance(30 * time.Minute)
			case "future":
				clock.Advance(-2 * time.Second)
			case "old attempt":
				clock.Advance(30 * time.Second)
			case "renewal":
				var err error
				o.Record, err = RenewLockRecordV2(o.Record, clock.Now(), o.Record.CLIVersion)
				if err != nil {
					t.Fatal(err)
				}
			case "canceled":
				ctx, cancel := context.WithCancel(o.Context)
				cancel()
				o.Context = ctx
			case "intent exists":
				if err := writePrivateFileExclusive(filepath.Join(o.Directory.path, "deployment-ownership-"+o.Record.OperationID+".json"), []byte("existing")); err != nil {
					t.Fatal(err)
				}
			case "directory mode":
				if err := os.Chmod(o.Directory.path, 0755); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := acquireDeploymentOwnership(o); err == nil {
				t.Fatal("invalid acquisition admitted")
			}
			if store.creates != 0 || store.swaps != 0 {
				t.Fatal("invalid acquisition wrote provider")
			}
		})
	}
}

func TestDeploymentOwnershipPreservesAmbiguousAttempt(t *testing.T) {
	for _, mode := range []string{"lost response", "canceled after write", "bad bytes", "bad descriptor", "expired after write", "result collision"} {
		t.Run(mode, func(t *testing.T) {
			o, store, clock := deploymentOptions(t)
			ctx, cancel := context.WithCancel(o.Context)
			defer cancel()
			o.Context = ctx
			store.afterWrite = func(h *BootstrapLockHandleV2) error {
				switch mode {
				case "lost response":
					return errors.New("synthetic lost response")
				case "canceled after write":
					cancel()
				case "bad bytes":
					h.Bytes = []byte("corrupt")
				case "bad descriptor":
					h.Descriptor.CRC32C++
				case "expired after write":
					clock.Advance(30 * time.Second)
				case "result collision":
					return writePrivateFileExclusive(filepath.Join(o.Directory.path, "deployment-owned-"+o.Record.OperationID+".json"), []byte("foreign"))
				}
				return nil
			}
			if _, err := acquireDeploymentOwnership(o); err == nil {
				t.Fatal("ambiguous acquisition admitted")
			}
			if store.creates != 1 || store.swaps != 0 {
				t.Fatal("unexpected provider mutation count")
			}
			h, err := store.ReadExact(context.Background())
			if err != nil || h.Record.State != LockStateHeld {
				t.Fatal("ambiguous lock released", err)
			}
			if _, err := acquireDeploymentOwnership(o); err == nil || store.creates != 1 || store.swaps != 0 {
				t.Fatal("ambiguous operation retried")
			}
		})
	}
}

func TestDeploymentOwnershipLeaseGapCannotRenew(t *testing.T) {
	o, store, clock := deploymentOptions(t)
	manager, err := acquireDeploymentOwnership(o)
	if err != nil {
		t.Fatal(err)
	}
	defer stopDeploymentManager(t, manager)
	clock.Advance(EnvironmentLockLease)
	if _, err := manager.RenewNow(o.Context); err == nil {
		t.Fatal("expired lease renewed")
	}
	if store.swaps != 0 {
		t.Fatal("lease gap reached provider mutation")
	}
	clock.Advance(-EnvironmentLockLease)
	if _, err := manager.ObserveOwnership(o.Context); err == nil {
		t.Fatal("fatal lease gap resurrected")
	}
}

func TestDeploymentOwnershipLateRenewalCannotIssueEvidence(t *testing.T) {
	o, store, clock := deploymentOptions(t)
	manager, err := acquireDeploymentOwnership(o)
	if err != nil {
		t.Fatal(err)
	}
	defer stopDeploymentManager(t, manager)
	clock.Advance(time.Second)
	store.afterWrite = func(h *BootstrapLockHandleV2) error { clock.Advance(EnvironmentLockLease); return nil }
	if _, err := manager.ObserveOwnership(o.Context); err == nil {
		t.Fatal("late renewal issued evidence")
	}
	if store.swaps != 1 {
		t.Fatal("renewal did not dispatch exactly once")
	}
	if _, err := manager.RenewNow(o.Context); err == nil || store.swaps != 1 {
		t.Fatal("ambiguous renewal retried")
	}
	if _, err := manager.Release(o.Context); err == nil || store.swaps != 1 {
		t.Fatal("ambiguous ownership released")
	}
}

func TestDeploymentOwnershipCannotTakeOverExpiredHeldLock(t *testing.T) {
	o, store, clock := deploymentOptions(t)
	if _, err := store.EnvironmentLockStore.CreateHeld(o.Context, o.Record); err != nil {
		t.Fatal(err)
	}
	at := clock.Advance(EnvironmentLockLease + time.Second)
	o.Record.AcquiredAt = timePointer(at)
	o.Record.HeartbeatAt = timePointer(at)
	o.Record.LeaseUntil = timePointer(at.Add(EnvironmentLockLease))
	var err error
	o.Record, _, err = SealLockRecordV2(o.Record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquireDeploymentOwnership(o); err == nil {
		t.Fatal("expired holder taken over")
	}
	if store.creates != 0 || store.swaps != 0 {
		t.Fatal("expired holder mutated")
	}
}

func TestDeploymentOwnershipRejectsClockRegressionAtEveryBoundary(t *testing.T) {
	for _, boundary := range []struct {
		name   string
		call   int
		writes int
	}{
		{"initial read", 3, 0},
		{"persisted intent", 4, 0},
		{"provider write", 5, 1},
		{"provider readback", 6, 1},
		{"persisted result", 7, 1},
	} {
		t.Run(boundary.name, func(t *testing.T) {
			o, store, clock := deploymentOptions(t)
			started := clock.Now()
			calls := 0
			o.Clock = func() time.Time {
				calls++
				if calls == 1 {
					return started
				}
				if calls >= boundary.call {
					// Still after acquisition and the first observation, but before
					// the last accepted observation. No lease is yet expired.
					return started.Add(5 * time.Second)
				}
				return started.Add(10 * time.Second)
			}
			manager, err := acquireDeploymentOwnership(o)
			if manager != nil {
				stopDeploymentManager(t, manager)
			}
			if err == nil || manager != nil {
				t.Fatal("clock regression admitted an ownership actor")
			}
			if store.creates != boundary.writes || store.swaps != 0 {
				t.Fatal("unexpected provider mutation after clock regression")
			}
			if boundary.writes == 1 {
				held, readErr := store.ReadExact(context.Background())
				if readErr != nil || held.Record.State != LockStateHeld {
					t.Fatal("ambiguous acquisition was released", readErr)
				}
				if _, readErr := readPrivateFile(filepath.Join(o.Directory.path, "deployment-ownership-"+o.Record.OperationID+".json"), 128<<10); readErr != nil {
					t.Fatal("ambiguous acquisition lost its intent", readErr)
				}
			}
		})
	}
}
