// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestDiskGrowthCloudAdmissionBindsHistoryAndAllFreshComponents(t *testing.T) {
	f := growthReviewFixture(t)
	proposal, err := assembleDiskGrowthReview(f.basis, f.operation, f.next, f.capacity, f.available, f.protection, f.monthly, f.now)
	if err != nil {
		t.Fatal(err)
	}
	approve := func(r provision.DiskGrowthReview) control.DeploymentApproval {
		t.Helper()
		raw, e := json.Marshal(r)
		if e != nil {
			t.Fatal(e)
		}
		digest, e := r.SHA256()
		if e != nil {
			t.Fatal(e)
		}
		a, e := control.PrepareDiskGrowthApproval(raw, r.OperationID, r.Account, digest, r.Environment, f.now)
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	approval := approve(proposal.review)
	for _, field := range []string{"apply hash", "project number", "VM ID", "boot ID", "data ID", "creation time", "UUID", "volume hash", "recovery operation", "recovery hash", "prior growth"} {
		t.Run("historical "+field, func(t *testing.T) {
			r := proposal.review
			switch field {
			case "apply hash":
				r.ApplyApprovalSHA256 = strings.Repeat("a", 64)
			case "project number":
				r.ProjectNumber = "999999999999"
			case "VM ID":
				r.Instance.ID = "999999999999"
			case "boot ID":
				r.BootDisk.ID = "999999999999"
			case "data ID":
				r.DataDisk.ID = "999999999999"
			case "creation time":
				r.DataDisk.CreatedAt = r.DataDisk.CreatedAt.Add(time.Nanosecond)
			case "UUID":
				r.FilesystemUUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
			case "volume hash":
				r.OriginalVolumeSHA256 = strings.Repeat("a", 64)
			case "recovery operation":
				r.RecoveryOperationID = "op-8888888888888888"
			case "recovery hash":
				r.RecoverySHA256 = strings.Repeat("a", 64)
			case "prior growth":
				r.OldSizeGiB++
				r.PreviousGrowthOperationID = "op-7777777777777777"
				r.PreviousGrowthSHA256 = strings.Repeat("a", 64)
			}
			if f.basis.matchesApproval(approve(r), f.now) {
				t.Fatal("proposal substituted for original history")
			}
		})
	}
	for _, fault := range []string{"", "no approval", "monthly hash", "increment hash", "no inventory", "old monthly", "old protection", "old availability", "old capacity", "protection failure", "availability failure", "capacity failure", "permission failure", "wrong permission approval", "old permission", "permission expiry", "evidence expiry", "source changed", "cancelled", "clock reversal", "expired"} {
		t.Run(fault, func(t *testing.T) {
			b := *f.basis
			a := approval
			now := f.now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			monthly, increment := proposal.cost.CurrentJSON(), proposal.cost.IncrementJSON()
			if fault == "no approval" {
				a = control.DeploymentApproval{}
			}
			if fault == "monthly hash" {
				monthly[0] = '!'
			}
			if fault == "increment hash" {
				increment[0] = '!'
			}
			calls := 0
			reads := growthPreviewReads{
				monthly: func(context.Context) (diskGrowthMonthlyCost, error) {
					calls++
					m := f.monthly
					if fault == "no inventory" {
						m.retained = nil
					}
					if fault == "old monthly" {
						m.observedAt = now.Add(-time.Second)
					}
					return m, nil
				},
				protection: func(context.Context) (diskGrowthProtection, error) {
					calls++
					p := f.protection
					if fault == "old protection" {
						p.ObservedAt = now.Add(-time.Second)
					}
					if fault == "protection failure" {
						return p, errDiskResize
					}
					return p, nil
				},
				availability: func(context.Context) (diskGrowthAvailability, error) {
					calls++
					v := f.available
					if fault == "old availability" {
						v.ObservedAt = now.Add(-time.Second)
					}
					if fault == "availability failure" {
						return v, errDiskResize
					}
					return v, nil
				},
				capacity: func(context.Context) (HostDiskCapacityBinding, error) {
					calls++
					c := f.capacity
					if fault == "old capacity" {
						c.attachment.observedAt = now.Add(-time.Second)
					}
					if fault == "capacity failure" {
						return c, errDiskResize
					}
					return c, nil
				},
			}
			permission := func(ctx context.Context) (diskGrowthPermission, error) {
				calls++
				p, e := observeGrowthPermission(ctx, a, func() time.Time { return now }, time.Minute, growthPermissionReads{
					capacity: func(context.Context, HostDiskTarget) (HostDiskCapacityBinding, error) { return f.capacity, nil },
					permission: func(_ context.Context, target sdkIAMContextTarget) ([]byte, error) {
						return []byte(backupContextFixture(t, target, backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED"))), nil
					},
				})
				if e != nil {
					t.Fatal(e)
				}
				switch fault {
				case "permission failure":
					return diskGrowthPermission{}, errDiskResize
				case "wrong permission approval":
					p.approvalSHA = ""
				case "old permission":
					p.observedAt = now.Add(-time.Second)
				case "permission expiry":
					p.validUntil = now
				case "evidence expiry":
					now = f.protection.ValidUntil
					if !a.ValidAt(now) {
						t.Fatal("consent expired before evidence test")
					}
				case "source changed":
					b.sourceSHA = ""
				case "cancelled":
					cancel()
				case "clock reversal":
					now = now.Add(-time.Nanosecond)
				case "expired":
					now = a.ValidUntil()
				}
				return p, nil
			}
			got, e := observeDiskGrowthCloudAdmission(ctx, &b, a, monthly, increment, func() time.Time { return now }, time.Minute, reads, permission)
			if fault != "" {
				if e == nil || len(got.JSON()) != 0 {
					t.Fatal("unsafe cloud evidence accepted")
				}
				want := 5
				switch fault {
				case "no approval", "monthly hash", "increment hash":
					want = 0
				case "no inventory", "old monthly":
					want = 1
				case "old protection", "protection failure":
					want = 2
				case "old availability", "availability failure":
					want = 3
				case "old capacity", "capacity failure":
					want = 4
				}
				if calls != want {
					t.Fatalf("calls %d want %d", calls, want)
				}
				return
			}
			if e != nil || calls != 5 || !got.matches(&b, a, now) || got.validUntil != f.protection.ValidUntil {
				t.Fatal("valid cloud admission refused", e)
			}
			var wire struct {
				ExecutionAdmission                         string
				ReviewEvidence, CostComparison, Permission json.RawMessage
			}
			if json.Unmarshal(got.JSON(), &wire) != nil || wire.ExecutionAdmission != "not-established" || len(wire.ReviewEvidence) == 0 || len(wire.CostComparison) == 0 || len(wire.Permission) == 0 {
				t.Fatal("missing proof or overclaimed admission")
			}
			raw := got.JSON()
			raw[0] = '!'
			if !json.Valid(got.JSON()) {
				t.Fatal("alias")
			}
			if got.matches(&b, a, f.protection.ValidUntil) || got.matches(&b, a, a.ValidUntil()) || got.matches(&b, a, now.Add(-time.Second)) || got.matches(&b, control.DeploymentApproval{}, now) {
				t.Fatal("receipt escaped binding")
			}
		})
	}
}
