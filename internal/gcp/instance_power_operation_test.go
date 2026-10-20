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

func pendingInstancePowerFixture(t *testing.T, action string) (instancePowerSubmission, []byte, []byte, time.Time) {
	t.Helper()
	target, completed, dispatched, received := instancePowerSubmissionFixture(t, action)
	var op map[string]any
	if json.Unmarshal(completed, &op) != nil {
		t.Fatal("fixture")
	}
	op["status"], op["progress"] = "PENDING", 0
	delete(op, "startTime")
	delete(op, "endTime")
	pending, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	submission, err := parseInstancePowerSubmission(pending, target, dispatched, received)
	if err != nil {
		t.Fatal(err)
	}
	return submission, pending, completed, received
}

func powerWaitOperationReads(t *testing.T, sdk string) int {
	t.Helper()
	count := 0
	for _, call := range commandLog(t, sdk) {
		// Identity discovery is permitted. There is no operation search or
		// power mutation in this read-only boundary, including on refusal.
		if strings.Contains(call, "compute ") {
			if !strings.Contains(call, "compute operations describe operation-example ") ||
				!strings.Contains(call, "--zone=us-central1-a") ||
				!strings.Contains(call, "--project=example-project") {
				t.Fatal("power operation waiter searched, mutated, or changed scope", call)
			}
			count++
		}
	}
	return count
}

func TestNumericInstancePowerWaitBindsOriginalStopAndStart(t *testing.T) {
	for _, action := range []string{"stop", "start"} {
		t.Run(action, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
				t.Fatal(err)
			}
			submission, pending, completed, received := pendingInstancePowerFixture(t, action)
			client.clock = func() time.Time { return received.Add(3 * time.Second) }
			scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", string(pending), string(completed))
			got, err := client.waitOriginalInstancePowerOperation(context.Background(), submission, "123456789", received.Add(20*time.Second), time.Millisecond)
			if err != nil || !bytes.Equal(got, completed) {
				t.Fatal("original VM power operation not verified DONE", err)
			}
			if reads := powerWaitOperationReads(t, sdk); reads != 2 {
				t.Fatal("expected two reads of the original operation", reads)
			}
		})
	}
}

func TestNumericInstancePowerWaitRejectsUnboundOrExpiredSubmissionBeforeProvider(t *testing.T) {
	for _, fault := range []string{"zero", "changed operation", "changed action", "canceled", "expired", "future receipt", "unbounded deadline", "invalid interval"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			submission, _, _, received := pendingInstancePowerFixture(t, "stop")
			client.clock = func() time.Time { return received.Add(3 * time.Second) }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			until, interval := received.Add(20*time.Second), time.Millisecond
			switch fault {
			case "zero":
				submission = instancePowerSubmission{}
			case "changed operation":
				submission.operationID = "3999"
			case "changed action":
				submission.target.Action = "start"
			case "canceled":
				cancel()
			case "expired":
				until = received
			case "future receipt":
				client.clock = func() time.Time { return received.Add(-time.Second) }
			case "unbounded deadline":
				until = received.Add(16 * time.Minute)
			case "invalid interval":
				interval = 0
			}
			got, err := client.waitOriginalInstancePowerOperation(ctx, submission, "123456789", until, interval)
			if err == nil || len(got) != 0 || len(commandLog(t, sdk)) != 0 {
				t.Fatal("invalid power submission contacted provider or returned evidence", fault, err)
			}
		})
	}
}

func TestNumericInstancePowerWaitRejectsProviderDrift(t *testing.T) {
	for _, fault := range []string{"wrong project", "operation", "request", "action", "target", "insert time", "provider denied"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
				t.Fatal(err)
			}
			submission, _, completed, received := pendingInstancePowerFixture(t, "stop")
			client.clock = func() time.Time { return received.Add(3 * time.Second) }
			var op map[string]any
			if json.Unmarshal(completed, &op) != nil {
				t.Fatal("fixture")
			}
			project, exitCode := "123456789", 0
			switch fault {
			case "wrong project":
				project = "987654321"
			case "operation":
				op["id"] = "3999"
			case "request":
				op["clientOperationId"] = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
			case "action":
				op["operationType"] = "start"
			case "target":
				op["targetId"] = "4002"
			case "insert time":
				op["insertTime"] = submission.dispatchedAt.Format(time.RFC3339Nano)
			case "provider denied":
				exitCode = 1
			}
			answer, err := json.Marshal(op)
			if err != nil {
				t.Fatal(err)
			}
			if exitCode != 0 {
				answer = []byte("SYNTHETIC_SECRET")
			}
			scriptResponse(t, sdk, "compute_operations_describe_operation-example", string(answer), exitCode)
			got, err := client.waitOriginalInstancePowerOperation(context.Background(), submission, project, received.Add(20*time.Second), time.Millisecond)
			if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider drift accepted or output leaked", fault, err)
			}
			wantReads := 1
			if fault == "wrong project" {
				wantReads = 0
			}
			if reads := powerWaitOperationReads(t, sdk); reads != wantReads {
				t.Fatal("unexpected read count after drift", reads)
			}
		})
	}
}

func TestNumericInstancePowerWaitBindsNewlyObservedHistoryAcrossPolls(t *testing.T) {
	for _, fault := range []string{"start changed", "start removed", "status regressed", "progress regressed"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
				t.Fatal(err)
			}
			submission, _, completed, received := pendingInstancePowerFixture(t, "start")
			client.clock = func() time.Time { return received.Add(3 * time.Second) }
			var op map[string]any
			if json.Unmarshal(completed, &op) != nil {
				t.Fatal("fixture")
			}
			delete(op, "endTime")
			op["status"], op["progress"] = "RUNNING", 50
			first, _ := json.Marshal(op)
			switch fault {
			case "start changed":
				op["startTime"] = submission.dispatchedAt.Add(3 * time.Second).Format(time.RFC3339Nano)
			case "start removed":
				delete(op, "startTime")
			case "status regressed":
				op["status"] = "PENDING"
			case "progress regressed":
				op["progress"] = 49
			}
			second, _ := json.Marshal(op)
			scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", string(first), string(second), string(completed))
			got, err := client.waitOriginalInstancePowerOperation(context.Background(), submission, "123456789", received.Add(20*time.Second), time.Millisecond)
			if err == nil || len(got) != 0 || powerWaitOperationReads(t, sdk) != 2 {
				t.Fatal("changed polling history accepted", fault, err)
			}
		})
	}
}
