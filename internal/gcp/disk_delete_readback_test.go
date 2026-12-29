// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func diskDeletionReadbackFixture(t *testing.T) (diskSubmission, diskDeletionSubmission, []byte, time.Time) {
	t.Helper()
	a, insertion, _ := diskInsertionFixture(t)
	insertion = strings.Replace(insertion, `"id":"3001"`, `"kind":"compute#operation","progress":100,"id":"3001"`, 1)
	creationTarget := sdkDiskInsertTarget{Account: a.Account, Project: a.Request.Project, Zone: a.Request.Zone,
		RequestID: a.RequestID, Body: bytes.Clone(a.Request.Body)}
	creation, err := parseDiskSubmission([]byte(insertion), creationTarget, a.DispatchedAt, fixedClock())
	if err != nil {
		t.Fatal("creation fixture", err)
	}
	dispatched := fixedClock().Add(time.Second)
	received := dispatched.Add(5 * time.Second)
	zone := "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"
	target := sdkDiskDeleteIDTarget{Account: a.Account, Project: a.Request.Project, Zone: a.Request.Zone,
		DiskID: a.Disk.ID, DiskName: a.Disk.Name, RequestID: "22222222-2222-4333-8444-555555555555"}
	op := map[string]any{
		"id": "5001", "name": "operation-delete-example", "kind": "compute#operation",
		"selfLink": zone + "/operations/operation-delete-example", "zone": zone,
		"targetId": target.DiskID, "targetLink": zone + "/disks/" + target.DiskName,
		"clientOperationId": target.RequestID, "user": target.Account,
		"operationType": "delete", "status": "RUNNING", "progress": 0,
		"insertTime": dispatched.Add(time.Second).Format(time.RFC3339Nano),
		"startTime":  dispatched.Add(2 * time.Second).Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	deletion, err := parseDiskDeletionSubmission(raw, target, dispatched, received)
	if err != nil {
		t.Fatal("deletion fixture", err)
	}
	op["status"] = "DONE"
	op["progress"] = 100
	op["endTime"] = dispatched.Add(4 * time.Second).Format(time.RFC3339Nano)
	completed, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	return creation, deletion, completed, received
}

func TestNumericDiskDeleteReadbackNeedsTwoCompleteAbsenceInventories(t *testing.T) {
	for _, fault := range []string{"absent", "replacement", "provider denied", "wrong creation", "changed operation", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			creation, deletion, completed, received := diskDeletionReadbackFixture(t)
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
				t.Fatal(err)
			}
			client.clock = func() time.Time { return received.Add(3 * time.Second) }
			if fault == "changed operation" {
				completed = bytes.Replace(completed, []byte(`"id":"5001"`), []byte(`"id":"5002"`), 1)
			}
			scriptResponse(t, sdk, "compute_operations_describe_operation-delete-example", string(completed), 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			original := creation
			zoneURL := "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"
			replacement, err := json.Marshal([]instanceAbsenceWire{{ID: "4002", Name: creation.diskName, Zone: zoneURL}})
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "absent", "changed operation":
				scriptResponse(t, sdk, "compute_disks_list", `[]`, 0)
			case "replacement":
				scriptResponseSequence(t, sdk, "compute_disks_list", `[]`, string(replacement))
			case "provider denied":
				scriptResponse(t, sdk, "compute_disks_list", "SYNTHETIC_SECRET", 1)
			case "wrong creation":
				original.diskID = "4002"
			case "canceled":
				cancel()
			}
			readback, err := client.observeOriginalDiskDeletion(ctx, deletion, original, "123456789", received.Add(20*time.Second), time.Millisecond)
			if fault == "absent" {
				if err != nil || len(readback.operation) == 0 || len(readback.inventory[0]) == 0 ||
					len(readback.inventory[1]) == 0 || readback.observedAt.IsZero() {
					t.Fatal("two complete disk absence inventories not retained", err)
				}
			} else if err == nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || !readback.observedAt.IsZero() {
				t.Fatal("ambiguous disk deletion accepted or leaked provider output", fault, err)
			}
			if fault == "replacement" && (len(readback.operation) == 0 || len(readback.inventory[0]) == 0 || len(readback.inventory[1]) != 0) {
				t.Fatal("partial absence evidence was lost or overclaimed")
			}
			for _, call := range commandLog(t, sdk) {
				if strings.Contains(call, " disks list ") && (strings.Contains(call, "--zones=") ||
					!strings.Contains(call, "--format=json(id,name,zone)")) {
					t.Fatal("disk inventory scope changed", call)
				}
				if strings.Contains(call, " disks delete ") || strings.Contains(call, " disks create ") {
					t.Fatal("readback mutated provider", call)
				}
			}
		})
	}
}
