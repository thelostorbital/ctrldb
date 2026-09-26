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
