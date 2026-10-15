// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func originalMaintenanceInstanceFixture(h *originalVMMaintenanceHistory) map[string]any {
	r := h.review
	base := "https://compute.googleapis.com/compute/v1/projects/" + r.Project + "/zones/" + r.Zone + "/"
	return map[string]any{
		"id": r.Instance.ID, "name": r.Instance.Name, "selfLink": base + "instances/" + r.Instance.Name,
		"zone": base[:len(base)-1], "creationTimestamp": r.Instance.CreatedAt.Format(time.RFC3339Nano),
		"status": "RUNNING", "machineType": base + "machineTypes/" + r.MachineType, "deletionProtection": true,
		"disks": []any{map[string]any{"autoDelete": false}, map[string]any{"autoDelete": false}},
	}
}

func TestOriginalVMMaintenanceComputeBracketsNumericInstanceAndDisks(t *testing.T) {
	basis, review, now := originalMaintenanceFixture(t)
	h, err := readOriginalVMMaintenanceHistory(basis.source.directory, growthSourceJSON(t, review), now)
	if err != nil {
		t.Fatal(err)
	}
	wantTarget := teardownTarget{Account: review.Account, Project: review.Project, Kind: "compute-instance", Name: review.Instance.ID, Scope: review.Zone}
	for _, fault := range []string{
		"none", "nil history", "cancel before", "expired", "instance error", "capacity error", "missing instance", "unprotected", "not running", "wrong id", "wrong name", "wrong creation", "wrong zone", "wrong link", "wrong machine", "missing disks", "auto delete", "duplicate id", "alias protection", "capacity foreign", "capacity wrong boot", "capacity wrong data", "capacity expired", "capacity future", "instance drift", "expiry during capacity", "cancel during capacity", "clock reversal", "tampered history",
	} {
		t.Run(fault, func(t *testing.T) {
			at := now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			history := h
			if fault == "nil history" {
				history = nil
			}
			if fault == "cancel before" {
				cancel()
			}
			if fault == "expired" {
				at = h.review.ValidUntil
			}
			instanceReads, capacityReads := 0, 0
			capacity := HostDiskCapacityBinding{HostDiskBinding{h.basis.source.host, now, now.Add(time.Minute)}, h.basis.source.boot, h.basis.source.data}
			reads := vmMaintenanceComputeReads{
				instance: func(ctx context.Context, target teardownTarget) (teardownObservation, error) {
					instanceReads++
					if !sameGrowthRecord(target, wantTarget) || !target.validRead() || ctx.Err() != nil {
						t.Fatal("instance read did not use the original numeric target")
					}
					if fault == "instance error" {
						return teardownObservation{}, errors.New("provider unavailable")
					}
					if fault == "missing instance" {
						return teardownObservation{}, nil
					}
					vm := originalMaintenanceInstanceFixture(h)
					switch fault {
					case "unprotected":
						vm["deletionProtection"] = false
					case "not running":
						vm["status"] = "TERMINATED"
					case "wrong id":
						vm["id"] = "9001"
					case "wrong name":
						vm["name"] = "foreign-vm"
					case "wrong creation":
						vm["creationTimestamp"] = now.Format(time.RFC3339Nano)
					case "wrong zone":
						vm["zone"] = "https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-east1-b"
					case "wrong link":
						vm["selfLink"] = "https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-east1-b/instances/foreign"
					case "wrong machine":
						vm["machineType"] = "https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-east1-b/machineTypes/e2-standard-8"
					case "missing disks":
						vm["disks"] = nil
					case "auto delete":
						vm["disks"].([]any)[0].(map[string]any)["autoDelete"] = true
					case "alias protection":
						delete(vm, "deletionProtection")
						vm["DeletionProtection"] = true
					case "instance drift":
						if instanceReads == 2 {
							vm["fingerprint"] = "changed"
						}
					case "tampered history":
						history.review.EnrollmentSHA256 = ""
					}
					raw := growthSourceJSON(t, vm)
					if fault == "duplicate id" {
						raw = bytes.Replace(raw, []byte(`"id":`), []byte(`"id":"9001","id":`), 1)
					}
					return teardownObservation{Exists: true, Resource: raw}, nil
				},
				capacity: func(ctx context.Context, target HostDiskTarget) (HostDiskCapacityBinding, error) {
					capacityReads++
					if target != h.basis.source.host || ctx.Err() != nil {
						t.Fatal("capacity read did not use original instance and disks")
					}
					switch fault {
					case "capacity error":
						return HostDiskCapacityBinding{}, errors.New("provider unavailable")
					case "capacity foreign":
						capacity.attachment.target.Instance.ID = "9001"
					case "capacity wrong boot":
						capacity.boot.SizeGiB++
					case "capacity wrong data":
						capacity.data.SizeGiB++
					case "capacity expired":
						capacity.attachment.validUntil = now
					case "capacity future":
						capacity.attachment.observedAt = now.Add(time.Second)
					case "expiry during capacity":
						at = now.Add(time.Minute)
					case "cancel during capacity":
						cancel()
					case "clock reversal":
						at = now.Add(-time.Second)
					}
					return capacity, nil
				},
			}
			got, err := observeOriginalVMMaintenanceCompute(ctx, history, func() time.Time { return at }, time.Minute, reads)
			if fault == "none" {
				if err != nil || !got.current(h, now) || got.current(h, got.validUntil) || got.historyDigest != h.digest || instanceReads != 2 || capacityReads != 1 {
					t.Fatal("original instance evidence missing", got, err)
				}
			} else if err == nil || got.current(h, now) {
				t.Fatal("drifted VM/disk evidence accepted", got, err)
			}
			if (fault == "nil history" || fault == "cancel before" || fault == "expired") && instanceReads+capacityReads != 0 {
				t.Fatal("invalid history caused provider reads")
			}
		})
	}
}

func TestReadOriginalVMMaintenanceComputeRefusesInvalidHistoryBeforeSDK(t *testing.T) {
	basis, review, now := originalMaintenanceFixture(t)
	h, err := readOriginalVMMaintenanceHistory(basis.source.directory, growthSourceJSON(t, review), now)
	if err != nil {
		t.Fatal(err)
	}
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	c.clock = func() time.Time { return now }
	h.review.ValidUntil = now
	if _, err := c.readOriginalVMMaintenanceCompute(context.Background(), h); err == nil || len(commandLog(t, sdk)) != 0 {
		t.Fatal("expired review dispatched provider reads")
	}
	if _, err := (*ReadClient)(nil).readOriginalVMMaintenanceCompute(context.Background(), h); err == nil {
		t.Fatal("nil read client admitted")
	}
}
