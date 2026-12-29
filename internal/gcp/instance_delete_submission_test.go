// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"testing"
	"time"
)

func instanceDeletionFixture(t *testing.T) (sdkInstanceDeleteIDTarget, []byte, time.Time, time.Time) {
	t.Helper()
	target := instanceDeleteIDFixture()
	dispatched := time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)
	received := dispatched.Add(5 * time.Second)
	zone := "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"
	op := map[string]any{
		"id": "3001", "name": "operation-example", "kind": "compute#operation",
		"selfLink": zone + "/operations/operation-example", "zone": zone,
		// Deleting by numeric ID answers with the name (probe of 25 Dec 2026).
		"targetId": target.InstanceID, "targetLink": zone + "/instances/ctrldb-example-vm",
		"clientOperationId": target.RequestID, "user": target.Account,
		"operationType": "delete", "status": "DONE", "progress": 100,
		"insertTime": dispatched.Add(time.Second).Format(time.RFC3339Nano),
		"startTime":  dispatched.Add(2 * time.Second).Format(time.RFC3339Nano),
		"endTime":    dispatched.Add(4 * time.Second).Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	return target, raw, dispatched, received
}

func TestInstanceDeletionSubmissionBindsOriginalNumericTarget(t *testing.T) {
	target, raw, dispatched, received := instanceDeletionFixture(t)
	submitted, err := parseInstanceDeletionSubmission(raw, target, dispatched, received)
	if err != nil || submitted.operationID != "3001" || submitted.operationName != "operation-example" ||
		string(submitted.response) != string(raw) || submitted.target.InstanceID != target.InstanceID {
		t.Fatal("original numeric VM deletion operation not bound", err)
	}
	var op map[string]any
	if json.Unmarshal(raw, &op) != nil {
		t.Fatal("fixture")
	}
	op["status"] = "RUNNING"
	delete(op, "endTime")
	pending, _ := json.Marshal(op)
	if _, err := parseInstanceDeletionSubmission(pending, target, dispatched, received); err != nil {
		t.Fatal("valid pending operation refused", err)
	}
}

func TestInstanceDeletionSubmissionRejectsReplacementAndAmbiguity(t *testing.T) {
	target, good, dispatched, received := instanceDeletionFixture(t)
	for name, mutate := range map[string]func(map[string]any){
		"replacement": func(v map[string]any) { v["targetId"] = "4002" },
		"other numeric link": func(v map[string]any) {
			v["targetLink"] = "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/instances/4002"
		},
		"other collection": func(v map[string]any) {
			v["targetLink"] = "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/disks/ctrldb-example-vm"
		},
		"foreign actor":   func(v map[string]any) { v["user"] = "foreign@example.invalid" },
		"other request":   func(v map[string]any) { v["clientOperationId"] = "aaaaaaaa-2222-4333-8444-555555555555" },
		"other operation": func(v map[string]any) { v["operationType"] = "insert" },
		"wrong zone": func(v map[string]any) {
			v["zone"] = "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-b"
		},
		"failed": func(v map[string]any) { v["error"] = map[string]any{"errors": []any{map[string]any{"code": "FAILED"}}} },
		"missing progress": func(v map[string]any) {
			delete(v, "progress")
		},
		"null":        func(v map[string]any) { v["status"] = nil },
		"unknown":     func(v map[string]any) { v["secret"] = "synthetic" },
		"future time": func(v map[string]any) { v["insertTime"] = received.Add(time.Second).Format(time.RFC3339Nano) },
	} {
		t.Run(name, func(t *testing.T) {
			var op map[string]any
			if json.Unmarshal(good, &op) != nil {
				t.Fatal("fixture")
			}
			mutate(op)
			raw, _ := json.Marshal(op)
			if _, err := parseInstanceDeletionSubmission(raw, target, dispatched, received); err == nil {
				t.Fatal("contradictory VM deletion accepted")
			}
		})
	}
	if _, err := parseInstanceDeletionSubmission(append(good, []byte(`{}`)...), target, dispatched, received); err == nil {
		t.Fatal("trailing deletion response accepted")
	}
	bad := target
	bad.InstanceID = "ctrldb-example-vm"
	if _, err := parseInstanceDeletionSubmission(good, bad, dispatched, received); err == nil {
		t.Fatal("name-based target accepted")
	}
}
