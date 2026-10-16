// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestDeploymentPreparedRenewalPreservesOriginalLease(t *testing.T) {
	f := newDeploymentStoreFixture(t, true, 0, 41*time.Second)
	ctx := context.Background()
	held, err := f.store.CreateHeld(ctx, f.records[0])
	if err != nil {
		t.Fatal(err)
	}
	start := *f.now
	*f.now = start.Add(time.Second)
	draft, err := control.RenewLockRecordV2(held.Record, *f.now, held.Record.CLIVersion)
	if err != nil {
		t.Fatal(err)
	}
	f.gate.access.validUntil = start.Add(2 * time.Minute)
	f.gate.afterRead = func() { *f.now = start.Add(41 * time.Second) }
	// Exercise the full gate, as when the write's custody has run out.
	f.store.custodyUntil = time.Time{}
	calls := f.gate.calls
	if err := f.store.PrepareRenewal(ctx, held.Descriptor.Generation, draft); err != nil {
		t.Fatal("prepare", err)
	}
	if f.store.prepared.until.After(*held.Record.LeaseUntil) || f.store.prepared.until.After(*held.Record.AuthorizationValidUntil) {
		t.Fatal("renewal extended original authority")
	}
	before, _ := os.ReadFile(f.marker)
	if string(before) != "x" {
		t.Fatal("preparation mutated lock")
	}
	got, err := f.store.CompareAndSwap(ctx, held.Descriptor.Generation, f.records[1])
	if err != nil {
		t.Fatal("prepared renewal", err)
	}
	if !got.Record.AcquiredAt.Equal(*held.Record.AcquiredAt) || f.gate.calls != calls+1 || f.store.prepared != nil {
		t.Fatal("renewal changed acquisition or reused preparation")
	}
	raw, _ := os.ReadFile(f.marker)
	if string(raw) != "xx" {
		t.Fatal("expected one acquisition and one renewal")
	}
}
func TestDeploymentPreparedRenewalReusesRecentWriteCustody(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	ctx := context.Background()
	held, err := f.store.CreateHeld(ctx, f.records[0])
	if err != nil {
		t.Fatal(err)
	}
	*f.now = f.now.Add(time.Second)
	draft, err := control.RenewLockRecordV2(held.Record, *f.now, held.Record.CLIVersion)
	if err != nil {
		t.Fatal(err)
	}
	calls := f.gate.calls
	if err := f.store.PrepareRenewal(ctx, held.Descriptor.Generation, draft); err != nil {
		t.Fatal("prepare", err)
	}
	got, err := f.store.CompareAndSwap(ctx, held.Descriptor.Generation, draft)
	if err != nil || !got.Record.HeartbeatAt.Equal(*draft.HeartbeatAt) || f.gate.calls != calls {
		t.Fatal("renewal inside the write's custody repeated the gate", err, f.gate.calls-calls)
	}
	// Once custody reaches the floor, the next renewal runs the full gate.
	*f.now = f.store.custodyUntil.Add(-f.store.custodyFloor())
	next, err := control.RenewLockRecordV2(got.Record, *f.now, got.Record.CLIVersion)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.PrepareRenewal(ctx, got.Descriptor.Generation, next); err != nil || f.gate.calls == calls {
		t.Fatal("renewal near custody expiry skipped the gate", err)
	}
}
func TestDeploymentPreparedRenewalRefusesContinuityLoss(t *testing.T) {
	for _, fault := range []string{"no ownership", "lease expires during admission", "changed acquisition", "changed generation", "caller mutation", "lease expires after preparation", "original context canceled"} {
		t.Run(fault, func(t *testing.T) {
			f := newDeploymentStoreFixture(t, true)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "no ownership" {
				if f.store.PrepareRenewal(ctx, 125, f.records[1]) == nil {
					t.Fatal("unowned renewal prepared")
				}
				if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
					t.Fatal("unowned preparation wrote")
				}
				return
			}
			held, err := f.store.CreateHeld(ctx, f.records[0])
			if err != nil {
				t.Fatal(err)
			}
			*f.now = f.now.Add(time.Second)
			f.store.custodyUntil = time.Time{}
			draft := f.records[1]
			if fault == "lease expires after preparation" {
				f.gate.access.validUntil = f.store.approval.ValidUntil()
			}
			if fault == "lease expires during admission" {
				f.gate.access.validUntil = f.store.approval.ValidUntil()
				f.gate.afterRead = func() { *f.now = *held.Record.LeaseUntil }
				if f.store.PrepareRenewal(ctx, held.Descriptor.Generation, draft) == nil {
					t.Fatal("expired lease prepared")
				}
			} else {
				if err := f.store.PrepareRenewal(ctx, held.Descriptor.Generation, draft); err != nil {
					t.Fatal(err)
				}
				generation := held.Descriptor.Generation
				switch fault {
				case "changed acquisition":
					draft.AcquisitionID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
				case "changed generation":
					generation++
				case "lease expires after preparation":
					*f.now = *held.Record.LeaseUntil
				case "original context canceled":
					cancel()
					ctx = context.Background()
				case "caller mutation":
					draft.Holder.Hostname = "changed.example.invalid"
				}
				if _, err := f.store.CompareAndSwap(ctx, generation, draft); err == nil {
					t.Fatal("unbound renewal dispatched")
				}
			}
			writes, _ := os.ReadFile(f.marker)
			if string(writes) != "x" {
				t.Fatal("invalid renewal wrote provider")
			}
		})
	}
}

func TestDeploymentPreparedRenewalPreservesNewerCustody(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	ctx := context.Background()
	held, err := f.store.CreateHeld(ctx, f.records[0])
	if err != nil {
		t.Fatal(err)
	}
	*f.now = f.now.Add(time.Second)
	if err := f.store.PrepareRenewal(ctx, held.Descriptor.Generation, f.records[1]); err != nil {
		t.Fatal("prepare", err)
	}
	preparedUntil := f.store.prepared.until
	// A background refresh can finish between preparation and the actor's CAS.
	// Its bucket/permission evidence is newer, while the prepared write retains
	// the original deadline and exact generation.
	f.gate.access.validUntil = preparedUntil.Add(time.Minute)
	f.store.refreshCustody()
	refreshedUntil := f.store.custodyUntil
	refreshedReceipt := string(f.store.custodyReceipt)
	if !refreshedUntil.After(preparedUntil) {
		t.Fatal("refresh did not advance custody")
	}
	got, err := f.store.CompareAndSwap(ctx, held.Descriptor.Generation, f.records[1])
	if err != nil {
		t.Fatal("renewal", err)
	}
	if !got.Record.AcquiredAt.Equal(*held.Record.AcquiredAt) || f.store.ownedUntil.After(preparedUntil) {
		t.Fatal("renewal changed acquisition or extended prepared write authority")
	}
	if !f.store.custodyUntil.Equal(refreshedUntil) || !f.store.ownedAccess.validUntil.Equal(refreshedUntil) || string(f.store.custodyReceipt) != refreshedReceipt {
		t.Fatal("prepared renewal discarded newer verified custody")
	}
}

func TestDeploymentPreparedRenewalNewerCustodyCannotExtendPreparedWrite(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	ctx := context.Background()
	held, err := f.store.CreateHeld(ctx, f.records[0])
	if err != nil {
		t.Fatal(err)
	}
	*f.now = f.now.Add(time.Second)
	if err := f.store.PrepareRenewal(ctx, held.Descriptor.Generation, f.records[1]); err != nil {
		t.Fatal("prepare", err)
	}
	preparedUntil := f.store.prepared.until
	f.gate.access.validUntil = preparedUntil.Add(time.Minute)
	f.store.refreshCustody()
	if !f.store.custodyUntil.After(preparedUntil) {
		t.Fatal("refresh did not advance custody")
	}
	*f.now = preparedUntil
	if _, err := f.store.CompareAndSwap(ctx, held.Descriptor.Generation, f.records[1]); err == nil {
		t.Fatal("fresh custody authorized an expired prepared write")
	}
	writes, err := os.ReadFile(f.marker)
	if err != nil || string(writes) != "x" {
		t.Fatal("expired prepared renewal dispatched")
	}
}
