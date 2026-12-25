// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"testing"
	"time"
)

func subnetDeletionFixture(t *testing.T) (sdkSubnetDeleteIDTarget, []byte, time.Time, time.Time) {
	t.Helper()
	target := subnetDeleteIDFixture()
	dispatched := time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)
	received := dispatched.Add(5 * time.Second)
	region := "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1"
	op := map[string]any{
		"id": "3001", "name": "operation-example", "kind": "compute#operation",
		"selfLink": region + "/operations/operation-example", "region": region,
		"targetId": target.SubnetID, "targetLink": region + "/subnetworks/" + target.SubnetID,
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

func TestSubnetDeletionSubmissionBindsOriginalNumericTarget(t *testing.T) {
	target, raw, dispatched, received := subnetDeletionFixture(t)
	submitted, err := parseSubnetDeletionSubmission(raw, target, dispatched, received)
	if err != nil || submitted.operationID != "3001" || submitted.operationName != "operation-example" ||
		string(submitted.response) != string(raw) || submitted.target.SubnetID != target.SubnetID {
		t.Fatal("original numeric subnet deletion operation not bound", err)
	}
	var op map[string]any
	if json.Unmarshal(raw, &op) != nil {
		t.Fatal("fixture")
	}
	op["status"] = "RUNNING"
	delete(op, "endTime")
	pending, _ := json.Marshal(op)
	if _, err := parseSubnetDeletionSubmission(pending, target, dispatched, received); err != nil {
		t.Fatal("valid pending operation refused", err)
	}
}

// Compute Engine may answer a request by numeric ID with the subnet's name.
func TestSubnetDeletionSubmissionAcceptsItsOwnName(t *testing.T) {
	target, raw, dispatched, received := subnetDeletionFixture(t)
	var op map[string]any
	if json.Unmarshal(raw, &op) != nil {
		t.Fatal("fixture")
	}
	op["targetLink"] = "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/" + target.SubnetName
	body, _ := json.Marshal(op)
	if _, err := parseSubnetDeletionSubmission(body, target, dispatched, received); err != nil {
		t.Fatal("subnet named in its own deletion refused", err)
	}
}

func TestSubnetDeletionSubmissionRejectsReplacementAndAmbiguity(t *testing.T) {
	target, good, dispatched, received := subnetDeletionFixture(t)
	for name, mutate := range map[string]func(map[string]any){
		"replacement": func(v map[string]any) { v["targetId"] = "4002" },
		"other name": func(v map[string]any) {
			v["targetLink"] = "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/ctrldb-other-subnet"
		},
		"other numeric link": func(v map[string]any) {
			v["targetLink"] = "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/4002"
		},
		"foreign actor":   func(v map[string]any) { v["user"] = "foreign@example.invalid" },
		"other request":   func(v map[string]any) { v["clientOperationId"] = "aaaaaaaa-2222-4333-8444-555555555555" },
		"other operation": func(v map[string]any) { v["operationType"] = "insert" },
		"wrong region": func(v map[string]any) {
			v["region"] = "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1-b"
		},
		"failed":           func(v map[string]any) { v["error"] = map[string]any{"errors": []any{map[string]any{"code": "FAILED"}}} },
		"missing progress": func(v map[string]any) { delete(v, "progress") },
		"null":             func(v map[string]any) { v["status"] = nil },
		"unknown":          func(v map[string]any) { v["secret"] = "synthetic" },
		"future time":      func(v map[string]any) { v["insertTime"] = received.Add(time.Second).Format(time.RFC3339Nano) },
	} {
		t.Run(name, func(t *testing.T) {
			var op map[string]any
			if json.Unmarshal(good, &op) != nil {
				t.Fatal("fixture")
			}
			mutate(op)
			raw, _ := json.Marshal(op)
			if _, err := parseSubnetDeletionSubmission(raw, target, dispatched, received); err == nil {
				t.Fatal("contradictory subnet deletion accepted")
			}
		})
	}
	if _, err := parseSubnetDeletionSubmission(append(good, []byte(`{}`)...), target, dispatched, received); err == nil {
		t.Fatal("trailing deletion response accepted")
	}
	bad := target
	bad.SubnetID = target.SubnetName
	if _, err := parseSubnetDeletionSubmission(good, bad, dispatched, received); err == nil {
		t.Fatal("name-based target accepted")
	}
}
