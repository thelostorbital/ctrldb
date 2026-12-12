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

type adoptionBoundaryStore struct {
	EnvironmentLockStore
	observed         BootstrapLockHandleV2
	reads, mutations int
	afterRead        func()
}

func (s *adoptionBoundaryStore) ReadExact(context.Context) (BootstrapLockHandleV2, error) {
	s.reads++
	if s.afterRead != nil {
		s.afterRead()
	}
	return s.observed, nil
}
func (s *adoptionBoundaryStore) CompareAndSwap(context.Context, uint64, LockRecordV2) (BootstrapLockHandleV2, error) {
	s.mutations++
	return BootstrapLockHandleV2{}, errors.New("unexpected renewal")
}

func TestOwnershipAdoptionRejectsForeignLineageBeforeRenewal(t *testing.T) {
	for _, fault := range []string{"project", "environment", "operation", "plan id", "plan hash", "document hash", "contract", "binding", "approval extension", "acquired before approval", "caller record differs", "provider record differs", "descriptor content"} {
		t.Run(fault, func(t *testing.T) {
			envelope := fixtureEnvelopeV2(t)
			now := fixtureNow.Add(3 * time.Minute)
			holder := fixtureHolderV2()
			record, err := NewHeldLockRecordV2(envelope, holder, strings.Repeat("2", 32), now, envelope.Approval.ValidUntil, "v0.0.0-test")
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "project":
				record.Project = "foreign-project"
			case "environment":
				record.Environment = "foreign-env"
			case "operation":
				record.OperationID = "op-aaaaaaaaaaaaaaaa"
			case "plan id":
				record.PlanID = "plan-aaaaaaaaaaaaaaaa"
			case "plan hash":
				record.PlanV1Hash = strings.Repeat("a", 64)
			case "document hash":
				record.PlanDocumentSHA256 = strings.Repeat("a", 64)
			case "contract":
				record.ContractHash = strings.Repeat("a", 64)
			case "binding":
				record.EnvelopeBindingSHA256 = strings.Repeat("a", 64)
			case "approval extension":
				record.AuthorizationValidUntil = timePointer(envelope.Approval.ValidUntil.Add(time.Minute))
			case "acquired before approval":
				record.AcquiredAt = timePointer(envelope.Approval.ApprovedAt.Add(-time.Nanosecond))
			}
			// Create the foreign record in its own slot, then prove the manager
			// refuses importing that valid handle into the approved environment.
			bound, _ := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(func() time.Time { return now }), record.Environment)
			handle, err := bound.CreateHeld(context.Background(), record)
			if err != nil {
				t.Fatal(err)
			}
			observed := detachOwnershipHandle(handle)
			switch fault {
			case "caller record differs":
				handle.Record.PlanDocumentSHA256 = strings.Repeat("b", 64)
			case "provider record differs":
				observed.Record.PlanDocumentSHA256 = strings.Repeat("b", 64)
			case "descriptor content":
				handle.Descriptor.CRC32C++
				observed.Descriptor = handle.Descriptor
			}
			store := &adoptionBoundaryStore{observed: observed}
			runtime := ownershipRuntime{envelope: envelope, owner: BootstrapOwnerV1{Holder: holder}, mode: ownershipPrelock, lockStore: store, clock: func() time.Time { return now.Add(time.Second) }, cliVersion: "v0.0.0-test"}
			if _, err := runtime.adopt(context.Background(), handle); err == nil || store.mutations != 0 {
				t.Fatal("foreign adoption reached mutation", fault, err, store.mutations)
			}
		})
	}
}

func TestOwnershipAdoptionRechecksAfterProviderRead(t *testing.T) {
	for _, fault := range []string{"expired", "backward clock", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			envelope := fixtureEnvelopeV2(t)
			now := fixtureNow.Add(3 * time.Minute)
			holder := fixtureHolderV2()
			record, err := NewHeldLockRecordV2(envelope, holder, strings.Repeat("2", 32), now, envelope.Approval.ValidUntil, "v0.0.0-test")
			if err != nil {
				t.Fatal(err)
			}
			bound, _ := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(func() time.Time { return now }), envelope.Environment)
			handle, err := bound.CreateHeld(context.Background(), record)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			store := &adoptionBoundaryStore{observed: handle, afterRead: func() {
				switch fault {
				case "expired":
					now = *handle.Record.LeaseUntil
				case "backward clock":
					now = now.Add(-time.Nanosecond)
				case "canceled":
					cancel()
				}
			}}
			runtime := ownershipRuntime{envelope: envelope, owner: BootstrapOwnerV1{Holder: holder}, mode: ownershipPrelock, lockStore: store, clock: func() time.Time { return now }, cliVersion: "v0.0.0-test"}
			if _, err := runtime.adopt(ctx, handle); err == nil || store.reads != 1 || store.mutations != 0 || runtime.lock.Record.State == LockStateHeld {
				t.Fatal("invalid readback became held authority", err, store.reads, store.mutations)
			}
		})
	}
}
