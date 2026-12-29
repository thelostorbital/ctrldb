// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func subnetSubmissionFixture(t *testing.T, status string) (sdkSubnetInsertTarget, []byte, time.Time, time.Time) {
	t.Helper()
	target := subnetInsertTargetFixture(t)
	received := fixedClock()
	dispatched := received.Add(-3 * time.Second)
	fields := map[string]any{
		"region": "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1",
		"kind":   "compute#operation", "id": "3001", "name": "operation-example",
		"selfLink": "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/operations/operation-example",
		"targetId": "2001", "targetLink": "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/ctrldb-example-subnet",
		"operationType": "insert", "status": status, "user": target.Account, "clientOperationId": target.RequestID,
		"insertTime": dispatched.Add(time.Second), "progress": 0,
	}
	if status == "DONE" {
		fields["endTime"] = received.Add(-time.Second)
		fields["progress"] = 100
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return target, raw, dispatched, received
}
func TestSubnetSubmissionBindsOriginalResponse(t *testing.T) {
	for _, status := range []string{"PENDING", "RUNNING", "DONE"} {
		t.Run(status, func(t *testing.T) {
			target, raw, start, end := subnetSubmissionFixture(t, status)
			s, err := parseSubnetSubmission(raw, target, start, end)
			if err != nil || s.operationID != "3001" || s.operationName != "operation-example" || s.subnetID != "2001" || s.subnetName != "ctrldb-example-subnet" || s.target.NetworkID != target.NetworkID || s.target.Region != target.Region || s.target.RequestID != target.RequestID || !s.dispatchedAt.Equal(start) || !s.receivedAt.Equal(end) {
				t.Fatal("original binding lost", err)
			}
			if !bytes.Equal(raw, s.response) || !bytes.Equal(target.Body, s.target.Body) {
				t.Fatal("original bytes changed")
			}
			raw[0] = '!'
			target.Body[0] = '!'
			if !json.Valid(s.response) || !json.Valid(s.target.Body) {
				t.Fatal("caller can change original evidence")
			}
		})
	}
}
func TestSubnetSubmissionRejectsAmbiguousResponses(t *testing.T) {
	target, raw, start, end := subnetSubmissionFixture(t, "DONE")
	changes := map[string]func(map[string]json.RawMessage){
		"missing region": func(m map[string]json.RawMessage) { delete(m, "region") },
		"wrong region": func(m map[string]json.RawMessage) {
			m["region"] = json.RawMessage(`"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-east1"`)
		},
		"global operation": func(m map[string]json.RawMessage) {
			m["selfLink"] = json.RawMessage(`"https://www.googleapis.com/compute/v1/projects/example-project/global/operations/operation-example"`)
		},
		"wrong target region": func(m map[string]json.RawMessage) {
			m["targetLink"] = json.RawMessage(`"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-east1/subnetworks/ctrldb-example-subnet"`)
		},
		"missing target": func(m map[string]json.RawMessage) { delete(m, "targetId") },
		"foreign project": func(m map[string]json.RawMessage) {
			m["targetLink"] = json.RawMessage(`"https://www.googleapis.com/compute/v1/projects/foreign-project/regions/us-central1/subnetworks/ctrldb-example-subnet"`)
		},
		"zonal operation": func(m map[string]json.RawMessage) {
			m["selfLink"] = json.RawMessage(`"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/operations/operation-example"`)
		},
		"foreign request": func(m map[string]json.RawMessage) {
			m["clientOperationId"] = json.RawMessage(`"22222222-2222-4333-8444-555555555555"`)
		},
		"foreign account":   func(m map[string]json.RawMessage) { m["user"] = json.RawMessage(`"other@example.invalid"`) },
		"leading zero":      func(m map[string]json.RawMessage) { m["id"] = json.RawMessage(`"03001"`) },
		"delete":            func(m map[string]json.RawMessage) { m["operationType"] = json.RawMessage(`"delete"`) },
		"pending with end":  func(m map[string]json.RawMessage) { m["status"] = json.RawMessage(`"PENDING"`) },
		"unknown status":    func(m map[string]json.RawMessage) { m["status"] = json.RawMessage(`"OTHER"`) },
		"error":             func(m map[string]json.RawMessage) { m["error"] = json.RawMessage(`{}`) },
		"http error":        func(m map[string]json.RawMessage) { m["httpErrorStatusCode"] = json.RawMessage(`403`) },
		"diagnostic":        func(m map[string]json.RawMessage) { m["httpErrorMessage"] = json.RawMessage(`"SYNTHETIC_SECRET"`) },
		"unknown":           func(m map[string]json.RawMessage) { m["zone"] = json.RawMessage(`"us-central1-a"`) },
		"casing":            func(m map[string]json.RawMessage) { m["ID"] = m["id"]; delete(m, "id") },
		"null":              func(m map[string]json.RawMessage) { m["id"] = json.RawMessage(`null`) },
		"future insert":     func(m map[string]json.RawMessage) { m["insertTime"], _ = json.Marshal(end.Add(time.Second)) },
		"before dispatch":   func(m map[string]json.RawMessage) { m["insertTime"], _ = json.Marshal(start.Add(-time.Second)) },
		"end before insert": func(m map[string]json.RawMessage) { m["endTime"], _ = json.Marshal(start) },
		"future end":        func(m map[string]json.RawMessage) { m["endTime"], _ = json.Marshal(end.Add(time.Second)) },
		"start after end":   func(m map[string]json.RawMessage) { m["startTime"], _ = json.Marshal(end) },
		"progress":          func(m map[string]json.RawMessage) { m["progress"] = json.RawMessage(`101`) },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			var m map[string]json.RawMessage
			if json.Unmarshal(raw, &m) != nil {
				t.Fatal("fixture")
			}
			change(m)
			bad, _ := json.Marshal(m)
			s, err := parseSubnetSubmission(bad, target, start, end)
			if err == nil || len(s.response) != 0 {
				t.Fatal("ambiguous response accepted")
			}
			if strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("diagnostic leaked")
			}
		})
	}
	for _, bad := range [][]byte{append(bytes.Clone(raw), []byte("{}")...), []byte(strings.Replace(string(raw), `"id":"3001"`, `"id":"3001","id":"3001"`, 1)), bytes.Repeat([]byte("x"), 128<<10+1)} {
		if _, err := parseSubnetSubmission(bad, target, start, end); err == nil {
			t.Fatal("malformed response accepted")
		}
	}
	for _, when := range []time.Time{{}, end.Add(time.Second)} {
		if _, err := parseSubnetSubmission(raw, target, when, end); err == nil {
			t.Fatal("invalid dispatch window accepted")
		}
	}
}
