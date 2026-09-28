// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestRenewalRejectsLeaseGapAndAuthorizationExpiry(t *testing.T) {
	original := fixtureHeldLockV2(t)
	for _, at := range []time.Time{*original.LeaseUntil, original.LeaseUntil.Add(time.Second), *original.AuthorizationValidUntil} {
		if _, err := RenewLockRecordV2(original, at, "v0.0.0-test"); err == nil {
			t.Fatal("expired ownership renewed")
		}
	}
	if _, err := RenewLockRecordV2(original, original.LeaseUntil.Add(-time.Nanosecond), "v0.0.0-test"); err != nil {
		t.Fatal(err)
	}
	// Authorization can end before the lease; it is an independent boundary.
	early := original.HeartbeatAt.Add(time.Second)
	original.AuthorizationValidUntil = &early
	if _, err := RenewLockRecordV2(original, early, "v0.0.0-test"); err == nil {
		t.Fatal("expired authorization renewed")
	}
}

func TestQueuedHeartbeatCannotReviveExpiredOwnership(t *testing.T) {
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
	store := &failingOwnershipStore{EnvironmentLockStore: bound}
	ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
	manager := &OwnershipManager{requests: make(chan ownershipRequest), done: make(chan struct{})}
	runtime := &ownershipRuntime{lock: handle, lockStore: store, mode: ownershipLockV2, clock: func() time.Time { return *record.LeaseUntil }, ticker: ticker, cliVersion: "v0.0.0-test"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go manager.run(ctx, runtime)
	defer func() {
		ctx, finish := context.WithTimeout(context.Background(), 5*time.Second)
		defer finish()
		if err := manager.Stop(ctx); err != nil {
			t.Error(err)
		}
	}()
	// Delivery occurs after expiry, but the queued tick dates from a healthy lease.
	select {
	case ticker.ticks <- now.Add(time.Second):
	case <-time.After(5 * time.Second):
		t.Fatal("tick not received")
	}
	if _, _, _, err := manager.Snapshot(context.Background()); err == nil {
		t.Fatal("delayed tick retained healthy ownership")
	}
	if store.calls.Load() != 0 {
		t.Fatal("expired actor dispatched renewal")
	}
	if _, err := manager.RenewNow(context.Background()); err == nil {
		t.Fatal("expired actor resumed")
	}
}

// A manual observation already renews the original generation. Timer delivery
// does not authorize a second immediate write, or hide an expired boundary.
func TestOwnershipTimerRespectsRecentRenewalAndExpiry(t *testing.T) {
	for _, fault := range []string{"recent", "due", "lease expired", "approval expired", "backwards", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			r := fixtureHeldLockV2(t)
			at := r.HeartbeatAt.Add(time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "due":
				at = r.HeartbeatAt.Add(BootstrapHeartbeatInterval)
			case "lease expired":
				r.LeaseUntil = &at
			case "approval expired":
				r.AuthorizationValidUntil = &at
			case "backwards":
				at = r.HeartbeatAt.Add(-time.Second)
			case "canceled":
				cancel()
			}
			store := &failingOwnershipStore{failure: ErrPreconditionFailed}
			runtime := &ownershipRuntime{lock: BootstrapLockHandleV2{Record: r}, lockStore: store, mode: ownershipLockV2, clock: func() time.Time { return at }, cliVersion: "v0.0.0-test"}
			err := runtime.onTick(ctx, at)
			if (err == nil) != (fault == "recent") {
				t.Fatal("timer boundary", fault, err)
			}
			want := int32(0)
			if fault == "due" {
				want = 1
			}
			if store.calls.Load() != want {
				t.Fatal("unexpected timer provider writes", store.calls.Load())
			}
		})
	}
}
