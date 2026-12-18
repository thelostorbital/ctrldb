// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func resizeReadbackFixture(t *testing.T) (*ReadClient, string, HostDiskTarget, diskResizeSubmission, string) {
	t.Helper()
	c, sdk, host, _, data := hostCapacityFixture(t)
	scriptResponse(t, sdk, "compute_disks_describe_2002", strings.Replace(data, `"100"`, `"200"`, 1), 0)
	target, raw, _, _ := diskResizeSubmissionFixture(t)
	target.Account = host.Account
	target.Project = host.Project
	target.Zone = host.Zone
	target.DiskID = host.Data.ID
	target.DiskName = host.Data.Name
	dispatched := fixedClock().Add(-5 * time.Second)
	var op map[string]any
	if json.Unmarshal(raw, &op) != nil {
		t.Fatal("fixture")
	}
	op["targetId"] = target.DiskID
	op["targetLink"] = "https://www.googleapis.com/compute/v1/" + hostComputePath(host, "disks", target.DiskName)
	op["insertTime"] = dispatched.Add(time.Second).Format(time.RFC3339Nano)
	op["startTime"] = dispatched.Add(2 * time.Second).Format(time.RFC3339Nano)
	op["endTime"] = dispatched.Add(4 * time.Second).Format(time.RFC3339Nano)
	raw, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	submission, err := parseDiskResizeSubmission(raw, target, dispatched, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "compute_operations_describe_operation-example", string(raw), 0)
	return c, sdk, host, submission, string(raw)
}

func TestDiskResizeReadbackRequiresOriginalOperationAndExactCapacity(t *testing.T) {
	c, sdk, host, submission, _ := resizeReadbackFixture(t)
	boot, data := HostDiskCapacity{20, "pd-balanced"}, HostDiskCapacity{200, "pd-ssd"}
	result, err := c.observeResizedDisk(context.Background(), submission, host, boot, data, "123456789", fixedClock().Add(time.Minute))
	if err != nil || len(result.operation) == 0 || !result.capacity.Matches(host, boot, data, fixedClock()) || result.observedAt.IsZero() {
		t.Fatal("resize verification", err)
	}
	operations, disks := 0, 0
	for _, line := range providerCommandLog(t, sdk) {
		if strings.Contains(line, "compute operations describe") {
			operations++
		}
		if strings.Contains(line, "compute disks describe") {
			disks++
		}
		if strings.Contains(line, " resize ") || strings.Contains(line, " list ") && strings.Contains(line, "compute operations") {
			t.Fatal("readback mutated or reconstructed an operation", line)
		}
	}
	if operations != 2 || disks != 4 {
		t.Fatal("missing bracketed repeated observation", operations, disks)
	}
}

func TestDiskResizeReadbackPreservesPartialEvidenceAndRefusesDrift(t *testing.T) {
	for _, fault := range []string{"unchanged size", "larger size", "boot changed", "data type changed", "disk replaced", "operation replaced", "operation changed after capacity", "missing original", "wrong project number", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, host, submission, op := resizeReadbackFixture(t)
			_, _, _, base := hostDiskFixture(t)
			data := capacityResponse(base, "200", "pd-ssd")
			number := "123456789"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			wantPartial := true
			switch fault {
			case "unchanged size":
				data = strings.Replace(data, `"200"`, `"100"`, 1)
			case "larger size":
				data = strings.Replace(data, `"200"`, `"201"`, 1)
			case "boot changed":
				_, _, boot, _ := hostDiskFixture(t)
				scriptResponse(t, sdk, "compute_disks_describe_2001", capacityResponse(boot, "21", "pd-balanced"), 0)
			case "data type changed":
				data = strings.Replace(data, "pd-ssd", "pd-balanced", 1)
			case "disk replaced":
				data = strings.Replace(data, `"id":"2002"`, `"id":"2999"`, 1)
			case "operation replaced":
				scriptResponse(t, sdk, "compute_operations_describe_operation-example", strings.Replace(op, `"id":"3001"`, `"id":"3999"`, 1), 0)
				wantPartial = false
			case "operation changed after capacity":
				scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", op, strings.Replace(op, `"id":"3001"`, `"id":"3999"`, 1))
			case "missing original":
				submission.response = nil
				wantPartial = false
			case "wrong project number":
				number = "987654321"
				wantPartial = false
			case "canceled":
				cancel()
				wantPartial = false
			}
			scriptResponse(t, sdk, "compute_disks_describe_2002", data, 0)
			result, err := c.observeResizedDisk(ctx, submission, host, HostDiskCapacity{20, "pd-balanced"}, HostDiskCapacity{200, "pd-ssd"}, number, fixedClock().Add(time.Minute))
			if err == nil || !result.observedAt.IsZero() || result.capacity != (HostDiskCapacityBinding{}) || (len(result.operation) > 0) != wantPartial {
				t.Fatal("false success or lost evidence", err, wantPartial)
			}
		})
	}
}

func TestDiskResizeOperationRejectsRegressionAndOriginalIdentityChanges(t *testing.T) {
	for _, fault := range []string{"progress", "status", "start time", "end time", "target", "type", "future insert", "provider refusal", "clock backward", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, submission, raw := resizeReadbackFixture(t)
			changed := raw
			switch fault {
			case "progress":
				changed = strings.Replace(raw, `"progress":100`, `"progress":99`, 1)
			case "status":
				changed = strings.Replace(raw, `"status":"DONE"`, `"status":"PENDING"`, 1)
			case "start time":
				changed = strings.Replace(raw, submission.dispatchedAt.Add(2*time.Second).Format(time.RFC3339Nano), submission.dispatchedAt.Add(3*time.Second).Format(time.RFC3339Nano), 1)
			case "end time":
				changed = strings.Replace(raw, submission.dispatchedAt.Add(4*time.Second).Format(time.RFC3339Nano), fixedClock().Format(time.RFC3339Nano), 1)
			case "target":
				changed = strings.Replace(raw, `"targetId":"2002"`, `"targetId":"2999"`, 1)
			case "type":
				changed = strings.Replace(raw, `"operationType":"resize"`, `"operationType":"delete"`, 1)
			case "future insert":
				changed = strings.Replace(raw, submission.dispatchedAt.Add(time.Second).Format(time.RFC3339Nano), fixedClock().Add(time.Second).Format(time.RFC3339Nano), 1)
			case "provider refusal":
				scriptResponse(t, sdk, "compute_operations_describe_operation-example", "SYNTHETIC_SECRET_VALUE", 1)
			case "clock backward":
				c.clock = func() time.Time { return fixedClock().Add(-time.Second) }
			}
			until := fixedClock().Add(time.Minute)
			if fault == "deadline" {
				until = fixedClock()
			}
			if changed != raw {
				scriptResponse(t, sdk, "compute_operations_describe_operation-example", changed, 0)
			}
			result, err := c.waitOriginalDiskResizeOperation(context.Background(), submission, "123456789", until, time.Millisecond)
			if err == nil || len(result) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("unsafe operation completion", err)
			}
		})
	}
}
