// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func instanceSubmissionFixture(t *testing.T) (sdkInstanceInsertTarget, time.Time, time.Time, map[string]any) {
	t.Helper()
	target := instanceInsertTargetFixture(t)
	dispatched := time.Date(2026, 9, 23, 0, 0, 0, 0, time.UTC)
	received := dispatched.Add(10 * time.Second)
	var body struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(target.Body, &body) != nil {
		t.Fatal("reviewed instance name missing")
	}
	zone := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/zones/" + target.Zone
	wire := map[string]any{
		"id": "3001", "name": "operation-example", "selfLink": zone + "/operations/operation-example",
		"targetId": "4001", "targetLink": zone + "/instances/" + body.Name,
		"zone": zone, "clientOperationId": target.RequestID, "user": target.Account,
		"operationType": "insert", "status": "DONE", "kind": "compute#operation",
		"insertTime": dispatched.Add(time.Second).Format(time.RFC3339Nano),
		"startTime":  dispatched.Add(2 * time.Second).Format(time.RFC3339Nano),
		"endTime":    dispatched.Add(3 * time.Second).Format(time.RFC3339Nano), "progress": 100,
	}
	return target, dispatched, received, wire
}

func TestInstanceSubmissionBindsOriginalOperationAndIncarnation(t *testing.T) {
	target, dispatched, received, wire := instanceSubmissionFixture(t)
	raw, _ := json.Marshal(wire)
	submission, err := parseInstanceSubmission(raw, target, dispatched, received)
	if err != nil || submission.operationID != "3001" || submission.instanceID != "4001" ||
		submission.target.RequestID != target.RequestID || string(submission.response) != string(raw) {
		t.Fatal("original VM operation was not retained", err)
	}
	raw[0] = 'x'
	if submission.response[0] == 'x' {
		t.Fatal("caller mutated retained operation evidence")
	}
	delete(wire, "endTime")
	wire["status"] = "RUNNING"
	wire["progress"] = 20
	raw, _ = json.Marshal(wire)
	if _, err := parseInstanceSubmission(raw, target, dispatched, received); err != nil {
		t.Fatal("running original operation must remain observable", err)
	}
}

func TestInstanceSubmissionRejectsContradictoryOperation(t *testing.T) {
	target, dispatched, received, original := instanceSubmissionFixture(t)
	for name, mutate := range map[string]func(map[string]any){
		"wrong target": func(w map[string]any) {
			w["targetId"] = "4002"
			w["targetLink"] = "https://www.googleapis.com/compute/v1/projects/foreign-project/zones/us-central1-a/instances/foreign"
		},
		"wrong UUID":  func(w map[string]any) { w["clientOperationId"] = "11111111-2222-4333-8444-555555555556" },
		"wrong actor": func(w map[string]any) { w["user"] = "other@example.invalid" },
		"wrong zone": func(w map[string]any) {
			w["zone"] = "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-east1-a"
		},
		"failed": func(w map[string]any) {
			w["error"] = map[string]any{"errors": []any{map[string]any{"code": "QUOTA_EXCEEDED"}}}
		},
		"early insert":   func(w map[string]any) { w["insertTime"] = dispatched.Add(-time.Second).Format(time.RFC3339Nano) },
		"late end":       func(w map[string]any) { w["endTime"] = received.Add(time.Second).Format(time.RFC3339Nano) },
		"unknown":        func(w map[string]any) { w["credentials"] = "synthetic-secret" },
		"null":           func(w map[string]any) { w["targetId"] = nil },
		"bad status":     func(w map[string]any) { w["status"] = "SUSPENDED" },
		"missing target": func(w map[string]any) { delete(w, "targetId") },
	} {
		t.Run(name, func(t *testing.T) {
			wire := make(map[string]any, len(original))
			for key, value := range original {
				wire[key] = value
			}
			mutate(wire)
			raw, _ := json.Marshal(wire)
			if _, err := parseInstanceSubmission(raw, target, dispatched, received); !errors.Is(err, errInstanceInsert) {
				t.Fatal("contradictory VM operation accepted")
			}
		})
	}
	raw, _ := json.Marshal(original)
	if _, err := parseInstanceSubmission(append(raw, raw...), target, dispatched, received); !errors.Is(err, errInstanceInsert) {
		t.Fatal("trailing VM operation accepted")
	}
}
