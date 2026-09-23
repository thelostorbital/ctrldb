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

func instancePendingDeleteFixture(t *testing.T) (instanceDeletionSubmission, []byte, []byte, time.Time) {
	t.Helper()
	target, completed, dispatched, received := instanceDeletionFixture(t)
	var op map[string]any
	if json.Unmarshal(completed, &op) != nil {
		t.Fatal("fixture")
	}
	op["status"] = "RUNNING"
	op["progress"] = 50
	delete(op, "endTime")
	pending, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	submission, err := parseInstanceDeletionSubmission(pending, target, dispatched, received)
	if err != nil {
		t.Fatal(err)
	}
	return submission, pending, completed, received
}

func TestNumericInstanceDeleteWaitBindsOnlyOriginalOperation(t *testing.T) {
	client, sdk := testReadClient(t, "valid", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
		t.Fatal(err)
	}
	submission, pending, completed, received := instancePendingDeleteFixture(t)
	client.clock = func() time.Time { return received.Add(3 * time.Second) }
	scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", string(pending), string(completed))
	got, err := client.waitOriginalInstanceDeletionOperation(context.Background(), submission, "123456789", received.Add(20*time.Second), time.Millisecond)
	if err != nil || !bytes.Equal(got, completed) {
		t.Fatal("original numeric VM DELETE did not reach verified DONE", err)
	}
	opReads := 0
	for _, call := range commandLog(t, sdk) {
		if strings.Contains(call, "compute operations describe operation-example ") {
			opReads++
			if !strings.Contains(call, "--zone=us-central1-a") || !strings.Contains(call, "--project=example-project") {
				t.Fatal("wrong VM deletion operation scope", call)
			}
		}
		if strings.Contains(call, " operations list") || strings.Contains(call, " instances delete ") || strings.Contains(call, " instances create ") {
			t.Fatal("operation waiter searched or mutated provider", call)
		}
	}
	if opReads != 2 {
		t.Fatal("original VM deletion operation was not polled twice", opReads)
	}
}

func TestNumericInstanceDeleteWaitRejectsChangedOrStaleEvidence(t *testing.T) {
	for _, fault := range []string{"zero", "changed submission", "canceled", "expired", "unbounded deadline", "wrong project", "operation changed", "request changed", "provider denied"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
				t.Fatal(err)
			}
			submission, pending, _, received := instancePendingDeleteFixture(t)
			client.clock = func() time.Time { return received.Add(3 * time.Second) }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			projectNumber, until := "123456789", received.Add(20*time.Second)
			answer, exitCode := string(pending), 0
			switch fault {
			case "zero":
				submission = instanceDeletionSubmission{}
			case "changed submission":
				submission.operationID = "3999"
			case "canceled":
				cancel()
			case "expired":
				until = received
			case "unbounded deadline":
				until = received.Add(16 * time.Minute)
			case "wrong project":
				projectNumber = "987654321"
			case "operation changed":
				answer = strings.Replace(answer, `"id":"3001"`, `"id":"3999"`, 1)
			case "request changed":
				answer = strings.Replace(answer, submission.target.RequestID, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", 1)
			case "provider denied":
				answer, exitCode = "SYNTHETIC_SECRET", 1
			}
			scriptResponse(t, sdk, "compute_operations_describe_operation-example", answer, exitCode)
			got, err := client.waitOriginalInstanceDeletionOperation(ctx, submission, projectNumber, until, time.Millisecond)
			if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("ambiguous VM deletion operation accepted or leaked provider output", fault, err)
			}
			for _, call := range commandLog(t, sdk) {
				if strings.Contains(call, " operations list") || strings.Contains(call, " instances delete ") || strings.Contains(call, " instances create ") {
					t.Fatal("failure path searched or mutated provider", call)
				}
			}
		})
	}
}
