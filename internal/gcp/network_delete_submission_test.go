// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func networkDeleteSubmissionFixture(t *testing.T, status string) (sdkNetworkDeleteIDTarget, []byte, time.Time, time.Time) {
	t.Helper()
	target := networkDeleteIDFixture()
	dispatched := time.Date(2026, time.September, 23, 0, 0, 0, 0, time.UTC)
	received := dispatched.Add(3 * time.Second)
	scope := "https://compute.googleapis.com/compute/v1/projects/" + target.Project + "/global/"
	op := map[string]any{
		"kind": "compute#operation", "id": "3001", "name": "operation-example",
		"selfLink": scope + "operations/operation-example", "targetId": target.NetworkID,
		"targetLink": scope + "networks/" + target.NetworkID, "operationType": "delete",
		"status": status, "user": target.Account, "clientOperationId": target.RequestID,
		"insertTime": dispatched.Add(time.Second), "startTime": dispatched.Add(2 * time.Second),
		"progress": 70,
	}
	if status == "DONE" {
		op["endTime"] = dispatched.Add(2500 * time.Millisecond)
		op["progress"] = 100
	}
	raw, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	return target, raw, dispatched, received
}

func TestNumericNetworkDeleteSubmissionBindsOriginalResponse(t *testing.T) {
	for _, status := range []string{"PENDING", "RUNNING", "DONE"} {
		t.Run(status, func(t *testing.T) {
			target, raw, dispatched, received := networkDeleteSubmissionFixture(t, status)
			got, err := parseNetworkDeletionSubmission(raw, target, dispatched, received)
			if err != nil || got.target != target || got.operationID != "3001" || got.operationName != "operation-example" || !bytes.Equal(got.response, raw) {
				t.Fatal("direct numeric delete response not bound", err)
			}
			canonicalHost := bytes.ReplaceAll(raw, []byte("https://compute.googleapis.com/compute/v1/"), []byte("https://www.googleapis.com/compute/v1/"))
			if _, err := parseNetworkDeletionSubmission(canonicalHost, target, dispatched, received); err != nil {
				t.Fatal("documented Compute self-link host rejected", err)
			}
			raw[0] = '!'
			if got.response[0] == '!' {
				t.Fatal("original response aliased caller memory")
			}
		})
	}
}

func TestNumericNetworkDeleteSubmissionRejectsAmbiguity(t *testing.T) {
	target, raw, dispatched, received := networkDeleteSubmissionFixture(t, "RUNNING")
	var original map[string]any
	if err := json.Unmarshal(raw, &original); err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"other operation ID", func(v map[string]any) { v["id"] = "0" }},
		{"wrong operation link", func(v map[string]any) {
			v["selfLink"] = "https://compute.googleapis.com/compute/v1/projects/other-project/global/operations/operation-example"
		}},
		{"other incarnation", func(v map[string]any) { v["targetId"] = "2002" }},
		{"name fallback", func(v map[string]any) {
			v["targetLink"] = "https://compute.googleapis.com/compute/v1/projects/example-project/global/networks/example-network"
		}},
		{"foreign UUID", func(v map[string]any) { v["clientOperationId"] = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee" }},
		{"foreign account", func(v map[string]any) { v["user"] = "other@example.invalid" }},
		{"wrong operation", func(v map[string]any) { v["operationType"] = "insert" }},
		{"provider error", func(v map[string]any) { v["error"] = map[string]any{"errors": []any{}} }},
		{"HTTP error", func(v map[string]any) { v["httpErrorStatusCode"] = 409 }},
		{"missing progress", func(v map[string]any) { delete(v, "progress") }},
		{"impossible progress", func(v map[string]any) { v["progress"] = 101 }},
		{"early insert", func(v map[string]any) { v["insertTime"] = dispatched.Add(-time.Second) }},
		{"premature completion", func(v map[string]any) { v["endTime"] = dispatched.Add(2 * time.Second) }},
		{"unknown field", func(v map[string]any) { v["secret"] = "unexpected" }},
		{"null field", func(v map[string]any) { v["user"] = nil }},
	} {
		t.Run(change.name, func(t *testing.T) {
			copy := make(map[string]any, len(original))
			for k, v := range original {
				copy[k] = v
			}
			change.edit(copy)
			bad, err := json.Marshal(copy)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := parseNetworkDeletionSubmission(bad, target, dispatched, received); err == nil {
				t.Fatal("ambiguous direct delete response accepted")
			}
		})
	}
	for _, bad := range [][]byte{append(bytes.Clone(raw), []byte("{}")...), bytes.Replace(raw, []byte(`"user"`), []byte(`"User"`), 1), []byte(`{"id":"3001","id":"3002"}`)} {
		if _, err := parseNetworkDeletionSubmission(bad, target, dispatched, received); err == nil {
			t.Fatal("malformed direct delete response accepted")
		}
	}
	if _, err := parseNetworkDeletionSubmission(raw, target, received, dispatched); err == nil {
		t.Fatal("reversed dispatch window accepted")
	}
}
