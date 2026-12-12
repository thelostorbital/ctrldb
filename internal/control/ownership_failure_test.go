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

type failingOwnershipStore struct {
	EnvironmentLockStore
	calls    atomic.Int32
	failure  error
	entered  chan struct{}
	canceled chan struct{}
}

func (s *failingOwnershipStore) CompareAndSwap(ctx context.Context, _ uint64, _ LockRecordV2) (BootstrapLockHandleV2, error) {
	s.calls.Add(1)
	if s.entered != nil {
		close(s.entered)
		<-ctx.Done()
		close(s.canceled)
		return BootstrapLockHandleV2{}, ctx.Err()
	}
	return BootstrapLockHandleV2{}, s.failure
}
func ownershipFailureManager(t *testing.T, store *failingOwnershipStore) *OwnershipManager {
	t.Helper()
	now := fixtureNow.Add(3 * time.Minute)
	envelope := fixtureEnvelopeV2(t)
	record, err := NewHeldLockRecordV2(envelope, fixtureHolderV2(), strings.Repeat("2", 32), now, envelope.Approval.ValidUntil, "v0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	bound, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(func() time.Time { return now }), envelope.Environment)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := bound.CreateHeld(context.Background(), record)
	if err != nil {
		t.Fatal(err)
	}
	store.EnvironmentLockStore = bound
	manager := &OwnershipManager{requests: make(chan ownershipRequest), done: make(chan struct{})}
	ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
	runtime := &ownershipRuntime{envelope: envelope, lock: handle, lockStore: store, mode: ownershipLockV2, clock: func() time.Time { return now.Add(time.Second) }, ticker: ticker, cliVersion: "v0.0.0-test"}
	ctx, cancel := context.WithCancel(context.Background())
	go manager.run(ctx, runtime)
	t.Cleanup(func() {
		cancel()
		select {
		case <-manager.done:
		case <-time.After(5 * time.Second):
			t.Error("ownership actor did not stop")
		}
	})
	return manager
}
func TestOwnershipProviderFailurePermanentlyRefusesFurtherActions(t *testing.T) {
	for _, operation := range []ownershipOperation{operationRenew, operationContinuity, operationRelease} {
		t.Run(map[ownershipOperation]string{operationRenew: "renew", operationContinuity: "continuity", operationRelease: "release"}[operation], func(t *testing.T) {
			failure := errors.New("synthetic ambiguous provider outcome")
			store := &failingOwnershipStore{failure: failure}
			manager := ownershipFailureManager(t, store)
			if _, err := manager.request(context.Background(), operation, BootstrapLockHandleV2{}); !errors.Is(err, failure) {
				t.Fatal("provider failure lost", err)
			}
			for _, next := range []ownershipOperation{operationRenew, operationContinuity, operationRelease} {
				if _, err := manager.request(context.Background(), next, BootstrapLockHandleV2{}); !errors.Is(err, failure) {
					t.Fatal("failed ownership became usable", err)
				}
			}
			if store.calls.Load() != 1 {
				t.Fatal("provider mutation retried after ambiguous outcome")
			}
			handle, _, _, err := manager.Snapshot(context.Background())
			if !errors.Is(err, failure) || handle.Record.State != LockStateHeld {
				t.Fatal("snapshot hid failure or removed held state")
			}
			if err := manager.Stop(context.Background()); err != nil {
				t.Fatal(err)
			}
			if store.calls.Load() != 1 {
				t.Fatal("stop released remote lock")
			}
		})
	}
}
func TestOwnershipCallerCancellationReachesProviderAndFencesActor(t *testing.T) {
	store := &failingOwnershipStore{entered: make(chan struct{}), canceled: make(chan struct{})}
	manager := ownershipFailureManager(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := manager.RenewNow(ctx); result <- err }()
	select {
	case <-store.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("renew did not reach provider")
	}
	cancel()
	select {
	case <-store.canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("caller cancellation did not reach provider")
	}
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation outcome lost", err)
	}
	if _, err := manager.RenewNow(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled provider operation did not fence actor", err)
	}
	if store.calls.Load() != 1 {
		t.Fatal("canceled mutation was retried")
	}
}
func TestOwnershipAlreadyCanceledRequestNeverDispatches(t *testing.T) {
	store := &failingOwnershipStore{failure: errors.New("unexpected dispatch")}
	manager := ownershipFailureManager(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 100 {
		if _, err := manager.RenewNow(ctx); !errors.Is(err, context.Canceled) {
			t.Fatal("pre-canceled request accepted", err)
		}
	}
	if store.calls.Load() != 0 {
		t.Fatal("pre-canceled request reached provider")
	}
	if _, _, _, err := manager.Snapshot(context.Background()); err != nil {
		t.Fatal("pre-dispatch cancellation poisoned healthy owner", err)
	}
}
