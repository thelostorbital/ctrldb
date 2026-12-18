// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"errors"
	"testing"
	"time"
)

type preparedRenewalProbe struct {
	EnvironmentLockStore
	now              *time.Time
	delay            time.Duration
	reject, mutate   bool
	cancel           context.CancelFunc
	prepares, writes int
}

func (p *preparedRenewalProbe) PrepareRenewal(_ context.Context, _ uint64, draft LockRecordV2) error {
	p.prepares++
	*p.now = p.now.Add(p.delay)
	if p.mutate {
		draft.Holder.Hostname = "changed.example.invalid"
	}
	if p.cancel != nil {
		p.cancel()
	}
	if p.reject {
		return errors.New("synthetic preparation rejection")
	}
	return nil
}
func (p *preparedRenewalProbe) CompareAndSwap(ctx context.Context, g uint64, next LockRecordV2) (BootstrapLockHandleV2, error) {
	p.writes++
	return p.EnvironmentLockStore.CompareAndSwap(ctx, g, next)
}
func TestOwnershipRenewalPreparationPreservesContinuity(t *testing.T) {
	for _, fault := range []string{"none", "rejected", "lease expired", "authorization expired", "clock rollback", "canceled", "draft mutation"} {
		t.Run(fault, func(t *testing.T) {
			record := fixtureHeldLockV2(t)
			now := *record.HeartbeatAt
			if fault == "authorization expired" {
				record.AuthorizationValidUntil = timePointer(now.Add(20 * time.Second))
				var err error
				record, _, err = SealLockRecordV2(record)
				if err != nil {
					t.Fatal(err)
				}
			}
			bound, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(func() time.Time { return now }), record.Environment)
			if err != nil {
				t.Fatal(err)
			}
			held, err := bound.CreateHeld(context.Background(), record)
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Second)
			start := now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := &preparedRenewalProbe{EnvironmentLockStore: bound, now: &now, delay: 40 * time.Second, reject: fault == "rejected", mutate: fault == "draft mutation"}
			switch fault {
			case "lease expired":
				p.delay = record.LeaseUntil.Sub(now)
			case "authorization expired":
				p.delay = record.AuthorizationValidUntil.Sub(now)
			case "clock rollback":
				p.delay = -time.Second
			case "canceled":
				p.cancel = cancel
			}
			r := &ownershipRuntime{lock: held, lockStore: p, mode: ownershipLockV2, clock: func() time.Time { return now }, cliVersion: record.CLIVersion}
			got, err := r.renew(ctx, start)
			pass := fault == "none" || fault == "draft mutation"
			if (err == nil) != pass {
				t.Fatal(fault, err)
			}
			if !pass {
				if p.writes != 0 || r.lock.Descriptor != held.Descriptor {
					t.Fatal("expired or failed preparation dispatched")
				}
				return
			}
			if p.prepares != 1 || p.writes != 1 || !got.Record.HeartbeatAt.Equal(start.Add(p.delay)) || !got.Record.AcquiredAt.Equal(*record.AcquiredAt) || !got.Record.AuthorizationValidUntil.Equal(*record.AuthorizationValidUntil) || got.Record.Client.HeartbeatSequence != record.Client.HeartbeatSequence+1 || got.Record.Holder.Hostname != record.Holder.Hostname {
				t.Fatal("renewal changed owner or original deadline")
			}
		})
	}
}
func TestRenewalRecordDoesNotAliasCurrentOwner(t *testing.T) {
	current := fixtureHeldLockV2(t)
	name, acquired := current.Holder.Hostname, *current.AcquiredAt
	next, err := RenewLockRecordV2(current, current.HeartbeatAt.Add(time.Second), current.CLIVersion)
	if err != nil {
		t.Fatal(err)
	}
	next.Holder.Hostname = "changed.example.invalid"
	*next.AcquiredAt = next.AcquiredAt.Add(time.Second)
	if current.Holder.Hostname != name || !current.AcquiredAt.Equal(acquired) {
		t.Fatal("renewal aliased current ownership")
	}
}
