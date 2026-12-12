// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type ownershipEvidenceStore struct {
	EnvironmentLockStore
	fault        string
	reads, swaps int
	advance      time.Duration
	afterRead    func()
}

func (s *ownershipEvidenceStore) ReadExact(ctx context.Context) (BootstrapLockHandleV2, error) {
	s.reads++
	if s.afterRead != nil {
		defer s.afterRead()
	}
	h, err := s.EnvironmentLockStore.ReadExact(ctx)
	if err != nil {
		return h, err
	}
	switch s.fault {
	case "read":
		return BootstrapLockHandleV2{}, errors.New("synthetic provider read failure")
	case "bytes":
		h.Bytes = append(h.Bytes, ' ')
	case "hash":
		h.SHA256 = strings.Repeat("a", 64)
	case "record":
		h.Record.Holder.SessionID = strings.Repeat("3", 32)
	case "descriptor":
		h.Descriptor.Generation++
	}
	return h, nil
}
func (s *ownershipEvidenceStore) CompareAndSwap(ctx context.Context, g uint64, r LockRecordV2) (BootstrapLockHandleV2, error) {
	s.swaps++
	return s.EnvironmentLockStore.CompareAndSwap(ctx, g, r)
}
func evidenceManager(t *testing.T, fault string) (*OwnershipManager, *ownershipEvidenceStore, time.Time) {
	t.Helper()
	at := fixtureNow.Add(3 * time.Minute)
	envelope := fixtureEnvelopeV2(t)
	record, err := NewHeldLockRecordV2(envelope, fixtureHolderV2(), strings.Repeat("2", 32), at, envelope.Approval.ValidUntil, "v0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	bound, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(func() time.Time { return at }), envelope.Environment)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := bound.CreateHeld(context.Background(), record)
	if err != nil {
		t.Fatal(err)
	}
	store := &ownershipEvidenceStore{EnvironmentLockStore: bound, fault: fault}
	ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
	manager := &OwnershipManager{requests: make(chan ownershipRequest), done: make(chan struct{})}
	now := at.Add(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	go manager.run(ctx, &ownershipRuntime{lock: handle, lockStore: store, mode: ownershipLockV2, clock: func() time.Time { return now.Add(store.advance) }, ticker: ticker, cliVersion: "v0.0.0-test"})
	t.Cleanup(func() {
		cancel()
		select {
		case <-manager.done:
		case <-time.After(5 * time.Second):
			t.Error("owner did not stop")
		}
	})
	return manager, store, now
}
func TestOwnershipEvidenceRequiresExactFreshProviderReadback(t *testing.T) {
	for _, fault := range []string{"read", "bytes", "hash", "record", "descriptor"} {
		t.Run(fault, func(t *testing.T) {
			manager, store, now := evidenceManager(t, fault)
			evidence, err := manager.ObserveOwnership(context.Background())
			if err == nil || evidence.FreshAt(now) || evidence.SHA256() != "" || len(evidence.JSON()) != 0 {
				t.Fatal("unverified ownership evidence escaped")
			}
			if _, err = manager.RenewNow(context.Background()); err == nil {
				t.Fatal("readback failure did not fence owner")
			}
			if store.swaps != 1 || store.reads != 1 {
				t.Fatal("failed observation retried")
			}
		})
	}
}
func TestOwnershipEvidenceIsDetachedAndExpires(t *testing.T) {
	manager, store, now := evidenceManager(t, "")
	snapshot, _, _, err := manager.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Record.Holder.SessionID = strings.Repeat("9", 32)
	*snapshot.Record.LeaseUntil = now.Add(-time.Hour)
	snapshot.Bytes[0] = '!'
	evidence, err := manager.ObserveOwnership(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if store.swaps != 1 || store.reads != 1 || !evidence.FreshAt(now) || evidence.FreshAt(now.Add(-time.Nanosecond)) || !evidence.FreshAt(now.Add(OwnershipEvidenceValidity-time.Nanosecond)) || evidence.FreshAt(now.Add(OwnershipEvidenceValidity)) {
		t.Fatal("invalid evidence freshness or provider calls")
	}
	record := evidence.Record()
	if record.Holder.SessionID == snapshot.Record.Holder.SessionID {
		t.Fatal("snapshot altered actor authority")
	}
	original := record.Holder.SessionID
	record.Holder.SessionID = strings.Repeat("8", 32)
	data := evidence.JSON()
	data[0] = '!'
	if evidence.Record().Holder.SessionID != original || evidence.JSON()[0] == '!' {
		t.Fatal("evidence aliases caller memory")
	}
	if (OwnershipEvidence{}).FreshAt(now) {
		t.Fatal("zero evidence admitted")
	}
}

func TestOwnershipEvidenceRejectsReadbackDelayAndCancellation(t *testing.T) {
	for _, fault := range []string{"delay", "clock regression", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			manager, store, now := evidenceManager(t, "")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			store.afterRead = func() {
				switch fault {
				case "delay":
					store.advance = OwnershipEvidenceValidity
				case "clock regression":
					store.advance = -time.Second
				case "cancel":
					cancel()
				}
			}
			evidence, err := manager.ObserveOwnership(ctx)
			if err == nil || evidence.FreshAt(now) {
				t.Fatal("interrupted evidence escaped")
			}
			if _, err := manager.RenewNow(context.Background()); err == nil {
				t.Fatal("interrupted observation resumed")
			}
			if store.swaps != 1 {
				t.Fatal("interrupted observation retried")
			}
		})
	}
}

func TestOwnershipEvidenceRejectsCancellationBeforeBridgeCallback(t *testing.T) {
	manager, store, now := evidenceManager(t, "")
	snapshot, _, _, err := manager.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	runtime := &ownershipRuntime{lock: snapshot, lockStore: store, mode: ownershipLockV2, clock: func() time.Time { return now }, cliVersion: "v0.0.0-test"}
	requestContext, cancel := context.WithCancel(context.Background())
	defer cancel()
	store.afterRead = cancel
	// Model the interval before AfterFunc propagates cancellation: the caller
	// context is canceled by readback, but the provider context remains live.
	response := runtime.handle(context.Background(), ownershipRequest{ctx: requestContext, operation: operationObserve})
	if !errors.Is(response.err, context.Canceled) || response.evidence.FreshAt(now) || response.evidence.SHA256() != "" || runtime.fatal == nil {
		t.Fatal("canceled request published ownership or left actor unfenced")
	}
	before := store.swaps
	retry := runtime.handle(context.Background(), ownershipRequest{ctx: context.Background(), operation: operationRenew})
	if retry.err == nil || store.swaps != before {
		t.Fatal("canceled evidence permitted later renewal")
	}
}

// An observation reuses the newest verified renewal while it is recent, and
// renews again once it is older than OwnershipEvidenceReuse.
func TestOwnershipEvidenceReusesOnlyARecentVerifiedRenewal(t *testing.T) {
	manager, store, _ := evidenceManager(t, "")
	first, err := manager.ObserveOwnership(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	store.advance = OwnershipEvidenceReuse - time.Second
	again, err := manager.ObserveOwnership(context.Background())
	if err != nil || again.SHA256() != first.SHA256() || store.swaps != 1 || store.reads != 1 {
		t.Fatal("recent renewal not reused", err, store.swaps, store.reads)
	}
	store.advance = OwnershipEvidenceReuse
	next, err := manager.ObserveOwnership(context.Background())
	if err != nil || next.SHA256() == first.SHA256() || !next.ObservedAt().After(first.ObservedAt()) || store.swaps != 2 || store.reads != 2 {
		t.Fatal("stale renewal reused", err, store.swaps, store.reads)
	}
}

// Model a caller queued behind provider work that takes longer than the reuse
// scheduling interval. The verified proof must be delivered unchanged instead
// of spending another interval renewing it before returning to the binding.
func TestOwnershipQueuedObserverConsumesSlowRenewal(t *testing.T) {
	for _, fault := range []string{"queued", "later request", "timer", "expired", "canceled", "different generation"} {
		t.Run(fault, func(t *testing.T) {
			manager, store, now := evidenceManager(t, "")
			snapshot, _, _, err := manager.Snapshot(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			runtime := &ownershipRuntime{lock: snapshot, lockStore: store, mode: ownershipLockV2, clock: func() time.Time { return now }, cliVersion: "v0.0.0-test"}
			queued := time.Now()
			store.afterRead = func() { now = now.Add(35 * time.Second) }
			first, err := runtime.observeOwnership(context.Background(), time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			store.afterRead = nil
			if now.Sub(first.ObservedAt()) <= OwnershipEvidenceReuse {
				t.Fatal("renewal was not slow")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "later request":
				queued = runtime.evidenceVerifiedAt.Add(time.Nanosecond)
			case "timer":
				queued = time.Time{}
			case "expired":
				now = first.ValidUntil()
			case "canceled":
				cancel()
			case "different generation":
				runtime.lock.Descriptor.Generation++
			}
			before := store.swaps
			response := runtime.handle(ctx, ownershipRequest{ctx: ctx, operation: operationObserve, queuedAt: queued})
			if fault == "queued" {
				if response.err != nil || response.evidence.SHA256() != first.SHA256() || store.swaps != before || !response.evidence.ValidUntil().Equal(first.ValidUntil()) {
					t.Fatal("queued observer repeated renewal or changed proof", response.err, store.swaps)
				}
			} else {
				if response.err == nil && response.evidence.SHA256() == first.SHA256() {
					t.Fatal("ineligible queued reuse", fault)
				}
				if fault == "canceled" && store.swaps != before {
					t.Fatal("canceled request mutated")
				}
			}
		})
	}
}

func TestOwnershipQueuedTimerCannotOvertakeWaitingObserver(t *testing.T) {
	// Both select branches may be ready. Either selection must deliver the
	// completed proof before a new timer renewal, including its failure.
	for i := 0; i < 32; i++ {
		manager, store, now := evidenceManager(t, "")
		snapshot, _, _, err := manager.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		runtime := &ownershipRuntime{lock: snapshot, lockStore: store, mode: ownershipLockV2, clock: func() time.Time { return now }, cliVersion: "v0.0.0-test"}
		queued := time.Now()
		store.afterRead = func() { now = now.Add(35 * time.Second) }
		first, err := runtime.observeOwnership(context.Background(), time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		store.afterRead = nil
		store.fault = "read"
		ticker := &controllableTicker{ticks: make(chan time.Time, 1), stopped: make(chan struct{})}
		ticker.ticks <- now
		runtime.ticker = ticker
		actor := &OwnershipManager{requests: make(chan ownershipRequest, 1), done: make(chan struct{})}
		response := make(chan ownershipResponse, 1)
		actor.requests <- ownershipRequest{ctx: context.Background(), operation: operationObserve, queuedAt: queued, response: response}
		ctx, cancel := context.WithCancel(context.Background())
		go actor.run(ctx, runtime)
		select {
		case got := <-response:
			if got.err != nil || got.evidence.SHA256() != first.SHA256() {
				t.Errorf("timer overtook waiting observer: %v", got.err)
			}
		case <-time.After(5 * time.Second):
			t.Error("waiting observer starved")
		}
		cancel()
		select {
		case <-actor.done:
		case <-time.After(5 * time.Second):
			t.Fatal("actor did not stop")
		}
	}
}
