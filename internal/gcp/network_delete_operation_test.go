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

func TestNumericNetworkDeleteWaitBindsOnlyOriginalOperation(t *testing.T) {
	client, sdk := testReadClient(t, "valid", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
		t.Fatal(err)
	}
	target, raw, dispatched, received := networkDeleteSubmissionFixture(t, "RUNNING")
	submission, err := parseNetworkDeletionSubmission(raw, target, dispatched, received)
	if err != nil {
		t.Fatal(err)
	}
	var completed map[string]any
	if err := json.Unmarshal(raw, &completed); err != nil {
		t.Fatal(err)
	}
	completed["status"] = "DONE"
	completed["progress"] = 100
	completed["endTime"] = dispatched.Add(5 * time.Second)
	done, err := json.Marshal(completed)
	if err != nil {
		t.Fatal(err)
	}
	client.clock = func() time.Time { return received.Add(3 * time.Second) }
	scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", string(raw), string(done))
	got, err := client.waitOriginalNetworkDeletionOperation(context.Background(), submission, "123456789", received.Add(20*time.Second), time.Millisecond)
	if err != nil || !bytes.Equal(got, done) {
		t.Fatal("original DELETE did not reach verified DONE", err)
	}
	opReads := 0
	for _, call := range commandLog(t, sdk) {
		if strings.Contains(call, "compute operations describe operation-example ") {
			opReads++
			if !strings.Contains(call, "--global") {
				t.Fatal("wrong operation scope")
			}
		}
		if strings.Contains(call, " operations list") || strings.Contains(call, " networks delete ") || strings.Contains(call, " networks create ") {
			t.Fatal("operation waiter searched or mutated provider")
		}
	}
	if opReads != 2 {
		t.Fatal("original operation was not polled twice", opReads)
	}
}

func TestNumericNetworkDeleteWaitRejectsChangedOrStaleEvidence(t *testing.T) {
	for _, fault := range []string{"zero", "changed submission", "canceled", "expired", "unbounded deadline", "wrong project", "operation changed", "request changed", "provider denied", "never completed"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
				t.Fatal(err)
			}
			target, raw, dispatched, received := networkDeleteSubmissionFixture(t, "RUNNING")
			submission, err := parseNetworkDeletionSubmission(raw, target, dispatched, received)
			if err != nil {
				t.Fatal(err)
			}
			client.clock = func() time.Time { return received.Add(3 * time.Second) }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			projectNumber := "123456789"
			until := received.Add(20 * time.Second)
			answer := string(raw)
			exitCode := 0
			switch fault {
			case "zero":
				submission = networkDeletionSubmission{}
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
				answer = strings.Replace(answer, target.RequestID, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", 1)
			case "provider denied":
				answer, exitCode = "SYNTHETIC_SECRET", 1
			case "never completed":
				client.clock = func() time.Time { return received.Add(3 * time.Second) }
				deadlineCtx, deadlineCancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
				defer deadlineCancel()
				ctx = deadlineCtx
			}
			scriptResponse(t, sdk, "compute_operations_describe_operation-example", answer, exitCode)
			got, err := client.waitOriginalNetworkDeletionOperation(ctx, submission, projectNumber, until, time.Millisecond)
			if err == nil || len(got) != 0 {
				t.Fatal("ambiguous deletion operation accepted", fault)
			}
			if strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider diagnostic leaked")
			}
			for _, call := range commandLog(t, sdk) {
				if strings.Contains(call, " operations list") || strings.Contains(call, " networks delete ") || strings.Contains(call, " networks create ") {
					t.Fatal("failure path searched or mutated provider")
				}
			}
		})
	}
}
