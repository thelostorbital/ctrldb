// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func diskInsertionFixture(t *testing.T) (diskInsertAttempt, string, string) {
	t.Helper()
	r, id, disk := provisionedDiskFixture(t)
	a := diskInsertAttempt{Account: "operator@example.invalid", Request: r, Disk: id, OperationID: "3001", OperationName: "operation-example", RequestID: "11111111-2222-4333-8444-555555555555", DispatchedAt: fixedClock().Add(-2 * time.Minute)}
	zone := "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"
	op := diskInsertionWire{networkInsertionWire: networkInsertionWire{ID: a.OperationID, Name: a.OperationName, SelfLink: zone + "/operations/" + a.OperationName, TargetID: id.ID, TargetLink: zone + "/disks/" + id.Name, OperationType: "insert", Status: "DONE", User: a.Account, InsertTime: a.DispatchedAt.Add(time.Second), EndTime: fixedClock().Add(-time.Second)}, ClientOperationID: a.RequestID, Zone: zone}
	raw, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	return a, strings.Replace(string(raw), `,"error":null`, "", 1), disk
}
func TestDiskInsertionReadbackRetainsOriginalOperation(t *testing.T) {
	for _, fault := range []string{"none", "disk failure", "operation replaced", "pending", "foreign request", "expired", "backward", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			a, op, disk := diskInsertionFixture(t)
			after := op
			switch fault {
			case "expired", "backward":
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls < 6 {
						return fixedClock()
					}
					if fault == "expired" {
						return fixedClock().Add(time.Hour)
					}
					return fixedClock().Add(-time.Second)
				}
			case "disk failure":
				disk = strings.Replace(disk, `"sourceImageId":"12345"`, `"sourceImageId":"9999"`, 1)
			case "operation replaced":
				after = strings.Replace(op, `"id":"3001"`, `"id":"3999"`, 1)
			case "pending":
				op = strings.Replace(op, `"status":"DONE"`, `"status":"RUNNING"`, 1)
			case "foreign request":
				op = strings.Replace(op, a.RequestID, "22222222-2222-4333-8444-555555555555", 1)
			}
			scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", op, after)
			scriptResponse(t, sdk, "compute_disks_describe_2001", disk, 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := c.observeProvisionedDiskInsertion(ctx, a)
			if fault == "none" {
				if err != nil || len(got.operation) == 0 || !got.disk.Matches(a.Account, a.Request, a.Disk, fixedClock()) || got.observedAt.IsZero() || !got.validUntil.Equal(fixedClock().Add(c.evidenceTTL)) {
					t.Fatal("missing insertion binding", err)
				}
			} else {
				if err == nil || !got.observedAt.IsZero() {
					t.Fatal("failed insertion returned completion")
				}
				retained := fault == "disk failure" || fault == "operation replaced" || fault == "expired" || fault == "backward"
				if (len(got.operation) > 0) != retained {
					t.Fatal("lost original operation or invented evidence")
				}
				if retained && !strings.Contains(string(got.operation), `"id":"3001"`) {
					t.Fatal("replacement operation retained")
				}
				if fault == "operation replaced" && len(got.disk.JSON()) == 0 {
					t.Fatal("lost disk investigation evidence")
				}
			}
			log := providerCommandLog(t, sdk)
			if fault == "none" {
				// The original operation brackets two reads of the disk.
				reads := providerReads(t, sdk)
				want := []string{"compute operations describe", "compute disks describe", "compute disks describe", "compute operations describe"}
				if len(reads) != len(want) {
					t.Fatal("missing bracketing reads", reads)
				}
				for i, prefix := range want {
					if !strings.HasPrefix(reads[i], prefix) {
						t.Fatal("missing bracketing reads", reads)
					}
				}
			}
			if fault == "canceled" && len(log) != 0 {
				t.Fatal("canceled read dispatched")
			}
			for _, line := range log {
				if strings.Contains(line, "operations list") || strings.Contains(line, " create ") || strings.Contains(line, " delete ") {
					t.Fatal("operation search or mutation", line)
				}
				if strings.Contains(line, "operations describe") && (!strings.Contains(line, "operation-example") || !strings.Contains(line, "--zone=us-central1-a") || !strings.Contains(line, "--account=operator@example.invalid") || !strings.Contains(line, "--project=example-project")) {
					t.Fatal("unbound operation read")
				}
			}
		})
	}
}
func TestDiskInsertionRejectsWrongLineageAndAmbiguousProviderData(t *testing.T) {
	a, raw, _ := diskInsertionFixture(t)
	for _, bad := range []string{
		strings.Replace(raw, `"id":"3001"`, `"id":"3001","id":"3001"`, 1),
		strings.Replace(raw, `"id":`, `"ID":`, 1),
		strings.Replace(raw, `"targetId":"2001"`, `"targetId":"2002"`, 1),
		strings.Replace(raw, "example-project", "foreign-project", 1),
		strings.Replace(raw, "operator@example.invalid", "other@example.invalid", 1),
		strings.Replace(raw, `"operationType":"insert"`, `"operationType":"delete"`, 1),
		strings.Replace(raw, `"status":"DONE"`, `"status":"PENDING"`, 1),
		strings.Replace(raw, `"id":"3001"`, `"id":"3001","error":{}`, 1),
		strings.Replace(raw, `"id":"3001"`, `"id":"3001","error":null`, 1),
		strings.Replace(raw, `"id":"3001"`, `"id":"3001","httpErrorStatusCode":403`, 1),
		strings.Replace(raw, `"id":"3001"`, `"id":"3001","httpErrorMessage":"SYNTHETIC_SECRET_VALUE"`, 1),
		strings.Replace(raw, a.DispatchedAt.Add(time.Second).Format(time.RFC3339Nano), a.DispatchedAt.Add(-time.Second).Format(time.RFC3339Nano), 1),
		strings.Replace(raw, fixedClock().Add(-time.Second).Format(time.RFC3339Nano), fixedClock().Add(time.Second).Format(time.RFC3339Nano), 1),
		raw + "{}",
	} {
		if _, err := parseDiskInsertion([]byte(bad), a, fixedClock()); err == nil {
			t.Fatal("invalid insertion accepted", bad)
		}
	}
	for _, fault := range []string{"request id", "operation id", "dispatch time", "disk"} {
		b := a
		switch fault {
		case "request id":
			b.RequestID = "00000000-0000-0000-0000-000000000000"
		case "operation id":
			b.OperationID = "03001"
		case "dispatch time":
			b.DispatchedAt = b.Disk.CreatedAt.Add(time.Second)
		case "disk":
			b.Disk.ID = ""
		}
		c, sdk := testReadClient(t, "valid", 30*time.Second)
		if _, err := c.observeProvisionedDiskInsertion(context.Background(), b); err == nil || len(commandLog(t, sdk)) != 0 {
			t.Fatal("invalid attempt reached provider")
		}
	}
}
