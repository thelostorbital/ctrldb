// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"os"
	"testing"
	"time"
)

func TestCleanupAuthorityRefusesForeignRootAndUnverifiedCompletion(t *testing.T) {
	for _, success := range []bool{true, false} {
		a, r, data := completionAuthorityFixture(t, success)
		if err := a.RecordCompleted(context.Background(), r, data); err != nil {
			t.Fatal(err)
		}
		// The fixture's temporary root is not the approved /opt stack. A simulated
		// completion must not grant native-host cleanup authority on that root.
		if err := a.BeforeCleanup(context.Background(), r); err == nil {
			t.Fatal("foreign root or failed script authorized cleanup")
		}
		if !a.cleanupAttempted || a.cleanupIntent {
			t.Fatal("failed authorization reusable or intent recorded")
		}
		if _, err := a.staged.claim.root.Lstat(a.cleanupRecordName("cleanup.intent")); !os.IsNotExist(err) {
			t.Fatal("refusal wrote cleanup intent")
		}
		if err := a.BeforeCleanup(context.Background(), r); err == nil {
			t.Fatal("cleanup authorization replayed")
		}
	}
}

func TestCleanupReceiptRequiresOriginalCompletionAndKeepsClaim(t *testing.T) {
	for _, mode := range []string{"success", "no intent", "foreign", "not absent", "old time", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			a, r, data := completionAuthorityFixture(t, true)
			if err := a.RecordCompleted(context.Background(), r, data); err != nil {
				t.Fatal(err)
			}
			// Journal-only post-intent fixture; it does not prove real deletion or the
			// native-root authorization path, which remains a live acceptance gate.
			a.cleanupAttempted = true
			a.cleanupIntent = mode != "no intent"
			receipt := hostdocker.CleanupReceipt{Schema: "HostContainerCleanupV1", Completion: r, ObservedAt: time.Now().UTC(), ContainerAbsent: true}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "foreign":
				receipt.Completion.ContainerID = "foreign"
			case "not absent":
				receipt.ContainerAbsent = false
			case "old time":
				receipt.ObservedAt = r.ObservedAt.Add(-time.Second)
			case "canceled":
				cancel()
			}
			err := a.RecordCleaned(ctx, receipt)
			if (err == nil) != (mode == "success") {
				t.Fatalf("unexpected receipt result: %v", err)
			}
			c := a.staged.claim
			if _, err := c.root.Lstat(claimName); err != nil {
				t.Fatal("cleanup released claim")
			}
			if c.active != a.attempt.script.ID() {
				t.Fatal("cleanup advanced active step")
			}
			recorded, readErr := c.root.ReadFile(a.cleanupRecordName("cleanup.result"))
			if mode == "success" {
				var got struct {
					Receipt hostdocker.CleanupReceipt `json:"receipt"`
				}
				if readErr != nil || json.Unmarshal(recorded, &got) != nil || got.Receipt != receipt || a.cleaned == nil {
					t.Fatal("cleanup evidence missing")
				}
				if err := a.RecordCleaned(context.Background(), receipt); err == nil {
					t.Fatal("receipt replayed")
				}
			} else if !os.IsNotExist(readErr) || a.cleaned != nil {
				t.Fatal("invalid cleanup recorded")
			}
		})
	}
}
