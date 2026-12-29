// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"testing"
)

type scopeCountingStore struct {
	ControlStore
	writes int
}

func (s *scopeCountingStore) Create(ctx context.Context, name ControlObjectName, content []byte) (ObjectDescriptor, error) {
	s.writes++
	return s.ControlStore.Create(ctx, name, content)
}
func (s *scopeCountingStore) CompareAndSwap(ctx context.Context, name ControlObjectName, expected Generation, content []byte) (ObjectDescriptor, error) {
	s.writes++
	return s.ControlStore.CompareAndSwap(ctx, name, expected, content)
}

func TestBoundLockRejectsForeignEnvironmentBeforeWrite(t *testing.T) {
	for _, action := range []string{"create", "cas-held", "cas-released"} {
		t.Run(action, func(t *testing.T) {
			ctx := context.Background()
			raw := NewMemoryControlStore()
			counted := &scopeCountingStore{ControlStore: raw}
			bound, err := NewEnvironmentLockStore(counted, "other-environment")
			if err != nil {
				t.Fatal(err)
			}
			record := fixtureHeldLockV2(t)
			if action == "cas-released" {
				record, err = ReleasedLockRecordV2(record, "v0.0.0-test")
				if err != nil {
					t.Fatal(err)
				}
			}
			if action == "create" {
				_, err = bound.CreateHeld(ctx, record)
			} else {
				_, err = bound.CompareAndSwap(ctx, 1, record)
			}
			if err == nil || counted.writes != 0 || len(raw.Names()) != 0 {
				t.Fatal("foreign environment reached provider write", err, counted.writes)
			}
		})
	}
}

func TestBoundLockRejectsForeignEnvironmentOnRead(t *testing.T) {
	for _, released := range []bool{false, true} {
		t.Run(map[bool]string{false: "held", true: "released"}[released], func(t *testing.T) {
			ctx := context.Background()
			raw := NewMemoryControlStore()
			bound, err := NewEnvironmentLockStore(raw, "other-environment")
			if err != nil {
				t.Fatal(err)
			}
			record := fixtureHeldLockV2(t)
			if released {
				record, err = ReleasedLockRecordV2(record, "v0.0.0-test")
				if err != nil {
					t.Fatal(err)
				}
			}
			_, encoded, err := SealLockRecordV2(record)
			if err != nil {
				t.Fatal(err)
			}
			name, err := LockObjectName("other-environment")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = raw.Create(ctx, name, encoded); err != nil {
				t.Fatal(err)
			}
			if _, err = bound.ReadExact(ctx); err == nil {
				t.Fatal("foreign lock accepted under bound object name")
			}
		})
	}
}

func TestBoundLockKeepsMatchingEnvironmentLifecycle(t *testing.T) {
	ctx := context.Background()
	raw := NewMemoryControlStore()
	record := fixtureHeldLockV2(t)
	bound, err := NewEnvironmentLockStore(raw, record.Environment)
	if err != nil {
		t.Fatal(err)
	}
	first, err := bound.CreateHeld(ctx, record)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := bound.ReadExact(ctx)
	if err != nil || observed.SHA256 != first.SHA256 {
		t.Fatal("matching read", err)
	}
	released, err := ReleasedLockRecordV2(first.Record, "v0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	last, err := bound.CompareAndSwap(ctx, first.Descriptor.Generation, released)
	if err != nil || last.Record.State != LockStateReleased {
		t.Fatal("matching release", err)
	}
}
