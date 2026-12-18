// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"testing"
	"time"
)

func instancePowerSubmissionFixture(t *testing.T, action string) (sdkInstancePowerIDTarget, []byte, time.Time, time.Time) {
	t.Helper()
	target := instancePowerIDFixture(action)
	dispatched := time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)
	received := dispatched.Add(5 * time.Second)
	zone := "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"
	op := map[string]any{
		"id": "3001", "name": "operation-example", "kind": "compute#operation",
		"selfLink": zone + "/operations/operation-example", "zone": zone,
		"targetId": target.InstanceID, "targetLink": zone + "/instances/" + target.InstanceID,
		"clientOperationId": target.RequestID, "user": target.Account,
		"operationType": action, "status": "DONE", "progress": 100,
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

func TestInstancePowerSubmissionBindsActionAndOriginalNumericTarget(t *testing.T) {
	for _, action := range []string{"stop", "start"} {
		target, raw, dispatched, received := instancePowerSubmissionFixture(t, action)
		submitted, err := parseInstancePowerSubmission(raw, target, dispatched, received)
		if err != nil || submitted.operationID != "3001" || string(submitted.response) != string(raw) || submitted.target.Action != action {
			t.Fatal("original numeric VM power operation not bound:", action, err)
		}
		var op map[string]any
		_ = json.Unmarshal(raw, &op)
		op["status"] = "PENDING"
		delete(op, "endTime")
		pending, _ := json.Marshal(op)
		if _, err := parseInstancePowerSubmission(pending, target, dispatched, received); err != nil {
			t.Fatal("valid pending power operation refused:", action, err)
		}
	}
}

func TestInstancePowerSubmissionRejectsWrongActionReplacementAndAmbiguity(t *testing.T) {
	target, good, dispatched, received := instancePowerSubmissionFixture(t, "stop")
	for name, mutate := range map[string]func(map[string]any){
		"opposite action": func(v map[string]any) { v["operationType"] = "start" },
		"deletion":        func(v map[string]any) { v["operationType"] = "delete" },
		"replacement":     func(v map[string]any) { v["targetId"] = "4002" },
		"named path": func(v map[string]any) {
			v["targetLink"] = "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/instances/ctrldb-example-vm"
		},
		"foreign actor": func(v map[string]any) { v["user"] = "foreign@example.invalid" },
		"other request": func(v map[string]any) { v["clientOperationId"] = "aaaaaaaa-2222-4333-8444-555555555555" },
		"wrong zone": func(v map[string]any) {
			v["zone"] = "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-b"
		},
		"failed":           func(v map[string]any) { v["error"] = map[string]any{"errors": []any{map[string]any{"code": "FAILED"}}} },
		"missing progress": func(v map[string]any) { delete(v, "progress") },
		"unknown":          func(v map[string]any) { v["secret"] = "synthetic" },
		"future time":      func(v map[string]any) { v["insertTime"] = received.Add(time.Second).Format(time.RFC3339Nano) },
		"done without end": func(v map[string]any) { delete(v, "endTime") },
	} {
		t.Run(name, func(t *testing.T) {
			var op map[string]any
			if json.Unmarshal(good, &op) != nil {
				t.Fatal("fixture")
			}
			mutate(op)
			raw, _ := json.Marshal(op)
			if _, err := parseInstancePowerSubmission(raw, target, dispatched, received); err == nil {
				t.Fatal("contradictory VM power operation accepted")
			}
		})
	}
	if _, err := parseInstancePowerSubmission(append(good, []byte(`{}`)...), target, dispatched, received); err == nil {
		t.Fatal("trailing power response accepted")
	}
	bad := target
	bad.Action = "reset"
	if _, err := parseInstancePowerSubmission(good, bad, dispatched, received); err == nil {
		t.Fatal("unsupported action target accepted")
	}
}
