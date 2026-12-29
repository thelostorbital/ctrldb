// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestDeploymentPreparedAcquisitionUsesFreshTimestampAfterSlowAdmission(t *testing.T) {
	for _, absent := range []bool{true, false} {
		t.Run(strconv.FormatBool(absent), func(t *testing.T) {
			f := newDeploymentStoreFixture(t, absent, 40*time.Second)
			start := *f.now
			f.gate.access.validUntil = start.Add(2 * time.Minute)
			f.gate.afterRead = func() { *f.now = start.Add(40 * time.Second) }
			generation := uint64(124)
			if absent {
				generation = 0
			}
			draft := approvedStoreRecord(t, f.store.approval, start)
			if err := f.store.PrepareAcquisition(context.Background(), generation, draft); err != nil {
				t.Fatal("prepare", err)
			}
			if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
				t.Fatal("preparation wrote provider", err)
			}
			if _, err := f.store.write(context.Background(), generation, f.records[0]); err != nil {
				t.Fatal("fresh exact write after bounded admission", err)
			}
			if f.gate.calls != 1 || f.store.prepared != nil {
				t.Fatal("preparation was reused or re-admitted")
			}
			raw, err := os.ReadFile(f.marker)
			if err != nil || string(raw) != "x" {
				t.Fatal("expected exactly one dispatch", err)
			}
		})
	}
}
func TestDeploymentPreparedAcquisitionRejectsChangedExpiredOrRepeatedUse(t *testing.T) {
	for _, fault := range []string{"rebound prepared guard", "missing prepared guard", "missing prepared guard binding", "changed acquisition", "caller mutates holder", "changed predecessor", "expired evidence", "clock rollback", "canceled", "preparation context canceled", "intervening read", "second preparation", "timestamp before preparation"} {
		t.Run(fault, func(t *testing.T) {
			f := newDeploymentStoreFixture(t, true)
			draft := f.records[0]
			parent, cancelParent := context.WithCancel(context.Background())
			defer cancelParent()
			if err := f.store.PrepareAcquisition(parent, 0, draft); err != nil {
				t.Fatal(err)
			}
			next := draft
			generation := uint64(0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "rebound prepared guard":
				access := &f.store.prepared.access
				access.guard.Original = bytes.ReplaceAll(access.guard.Original, []byte("YWJj"), []byte("ZGVm"))
				access.guardSHA256 = backupHash(access.guard.Original)
			case "missing prepared guard":
				f.store.prepared.access.guard = deploymentDeletionGuardRequest{}
			case "missing prepared guard binding":
				f.store.prepared.access.guardSHA256 = ""
			case "changed acquisition":
				next.AcquisitionID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
			case "caller mutates holder":
				draft.Holder.Hostname = "changed.example.invalid"
			case "changed predecessor":
				generation = 124
			case "expired evidence":
				*f.now = f.store.prepared.until
			case "clock rollback":
				*f.now = f.now.Add(-time.Second)
			case "canceled":
				cancel()
			case "preparation context canceled":
				cancelParent()
			case "intervening read":
				if _, err := f.store.ReadExact(ctx); err == nil {
					t.Fatal("prepared store permitted intervening read")
				}
			case "second preparation":
				if f.store.PrepareAcquisition(ctx, 0, draft) == nil {
					t.Fatal("repeated preparation accepted")
				}
			case "timestamp before preparation":
				f.store.prepared.preparedAt = f.now.Add(time.Second)
				*f.now = f.now.Add(2 * time.Second)
			}
			if _, err := f.store.write(ctx, generation, next); err == nil {
				t.Fatal("invalid prepared write accepted")
			}
			*f.now = draft.AcquiredAt.UTC()
			if _, err := f.store.write(context.Background(), 0, draft); err == nil {
				t.Fatal("failed preparation resurrected")
			}
			if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
				t.Fatal("invalid preparation dispatched", err)
			}
		})
	}
}
