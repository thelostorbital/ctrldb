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
)

func TestDiskGrowthPermissionRequiresExactFreshGrant(t *testing.T) {
	f := growthReviewFixture(t)
	review, err := assembleDiskGrowthReview(f.basis, f.operation, f.next, f.capacity, f.available, f.protection, f.monthly, f.now)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := review.review.SHA256()
	a, err := control.PrepareDiskGrowthApproval(review.JSON(), f.operation, f.basis.source.inputs.Account, digest, review.review.Environment, f.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"", "approval", "denied", "unknown", "principal", "permission", "resource", "parent", "duplicate", "unknown field", "drift", "read error", "capacity error", "disk replaced", "size changed", "boot changed", "old capacity", "expired capacity", "expired", "clock reversal", "cancelled", "ttl"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			now := f.now
			approval := a
			ttl := time.Minute
			if fault == "approval" {
				approval = control.DeploymentApproval{}
			}
			if fault == "ttl" {
				ttl = credentialCheckLifetime + time.Nanosecond
			}
			permissions, capacities := 0, 0
			reads := growthPermissionReads{
				capacity: func(_ context.Context, h HostDiskTarget) (HostDiskCapacityBinding, error) {
					capacities++
					if h != f.basis.source.host {
						t.Fatal("wrong capacity target")
					}
					got := f.capacity
					if capacities == 2 {
						switch fault {
						case "capacity error":
							return HostDiskCapacityBinding{}, errDiskResize
						case "disk replaced":
							got.attachment.target.Data.ID = "999999999999"
						case "size changed":
							got.data.SizeGiB++
						case "boot changed":
							got.boot.SizeGiB++
						case "old capacity":
							got.attachment.observedAt = f.now.Add(-time.Second)
						case "expired capacity":
							got.attachment.validUntil = f.now
						}
					}
					return got, nil
				},
				permission: func(_ context.Context, target sdkIAMContextTarget) ([]byte, error) {
					permissions++
					want := "projects/" + review.review.Project + "/zones/" + review.review.Zone + "/disks/" + review.review.DataDisk.ID
					if target.Probe.ResourceName != want || target.Probe.FullResourceName != "//compute.googleapis.com/"+want || target.Probe.Permission != "compute.disks.resize" || target.Probe.Principal != review.review.Account || target.ProjectNumber != review.review.ProjectNumber {
						t.Fatal("wrong permission tuple")
					}
					raw := []byte(backupContextFixture(t, target, backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")))
					if permissions == 2 {
						switch fault {
						case "denied":
							raw = []byte(backupContextFixture(t, target, backupAccessWire("CANNOT_ACCESS", "GRANTED", "DENIED")))
						case "unknown":
							raw = []byte(strings.ReplaceAll(string(raw), "DENY_ACCESS_STATE_NOT_DENIED", "DENY_ACCESS_STATE_UNKNOWN_INFO"))
						case "principal":
							raw = []byte(strings.ReplaceAll(string(raw), review.review.Account, "other@example.com"))
						case "permission":
							raw = []byte(strings.ReplaceAll(string(raw), "compute.disks.resize", "compute.disks.update"))
						case "resource":
							raw = []byte(strings.ReplaceAll(string(raw), review.review.DataDisk.ID, review.review.DataDisk.Name))
						case "parent":
							raw = []byte(strings.ReplaceAll(string(raw), "//compute.googleapis.com/"+want, "//cloudresourcemanager.googleapis.com/projects/"+review.review.Project))
						case "duplicate":
							raw = append([]byte(`{"decision":{},`), raw[1:]...)
						case "unknown field":
							raw = append([]byte(`{"extra":true,`), raw[1:]...)
						case "drift":
							raw = []byte(strings.ReplaceAll(string(raw), "PAB_ACCESS_STATE_NOT_ENFORCED", "PAB_ACCESS_STATE_ALLOWED"))
						case "read error":
							return nil, errDiskResize
						case "expired":
							now = a.ValidUntil()
						case "clock reversal":
							now = f.now.Add(-time.Nanosecond)
						case "cancelled":
							cancel()
						}
					}
					return raw, nil
				},
			}
			got, err := observeGrowthPermission(ctx, approval, func() time.Time { return now }, ttl, reads)
			if fault != "" {
				if err == nil || len(got.JSON()) != 0 {
					t.Fatal("unsafe permission accepted")
				}
				if (fault == "approval" || fault == "ttl") && (capacities != 0 || permissions != 0) {
					t.Fatal("invalid input caused reads")
				}
				return
			}
			if err != nil || capacities != 2 || permissions != 2 || !got.matches(a, now) || got.validUntil != f.capacity.Attachment().ValidUntil() || !a.ValidAt(got.validUntil) || !json.Valid(got.JSON()) {
				t.Fatal("valid grant rejected", err)
			}
			if got.matches(a, got.validUntil) || got.matches(a, now.Add(-time.Second)) || got.matches(control.DeploymentApproval{}, now) {
				t.Fatal("receipt escaped approval or time")
			}
			raw := got.JSON()
			raw[0] = '!'
			if !json.Valid(got.JSON()) {
				t.Fatal("receipt aliases")
			}
		})
	}
}
