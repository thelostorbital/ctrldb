// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
)

func TestStartAuthorityRequiresCreationAndExactHostRoot(t *testing.T) {
	c, m, now := stageFixture(t)
	staged := stageAsTestUser(t, c, m, now)
	attempt, err := c.StartStep(context.Background(), c.record.Request.Scripts[0], now)
	if err != nil {
		t.Fatal(err)
	}
	job := claimedJob(t, c, now)
	r := hostdocker.CreationReceipt{Schema: "HostContainerCreationV1", DaemonID: "fictional-daemon-id", ContainerID: strings.Repeat("a", 64), JobSHA256: job.SHA256(), Name: job.Name(), ObservedAt: now}
	for _, hasCreation := range []bool{false, true} {
		a := &creationAuthority{staged: staged, attempt: attempt, job: job}
		if hasCreation {
			a.created = &r
		}
		// Even with a simulated creation receipt, the real temporary root is
		// not the job's /opt root and must never authorize a start request.
		if err := a.BeforeStart(context.Background(), r, now); err == nil {
			t.Fatal("unproven creation or foreign host root accepted")
		}
		if !a.startConsumed {
			t.Fatal("failed start authority reusable")
		}
		if err := a.BeforeStart(context.Background(), r, now); err == nil {
			t.Fatal("start revalidation retried")
		}
	}
	name := "operation-" + c.record.Request.OperationID + "-" + attempt.script.ID() + ".start.intent.json"
	if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
		t.Fatal("invalid start intent persisted")
	}
}

func TestStartReceiptJournalDoesNotClaimQuiescence(t *testing.T) {
	c, m, now := stageFixture(t)
	staged := stageAsTestUser(t, c, m, now)
	attempt, err := c.StartStep(context.Background(), c.record.Request.Scripts[0], now)
	if err != nil {
		t.Fatal(err)
	}
	job := claimedJob(t, c, now)
	creation := hostdocker.CreationReceipt{DaemonID: "fictional-daemon-id", ContainerID: strings.Repeat("a", 64), JobSHA256: job.SHA256()}
	// Explicit post-intent state tests only receipt encoding/persistence.
	// It is not evidence of a root-Linux start or real Docker execution.
	a := &creationAuthority{staged: staged, attempt: attempt, job: job, created: &creation, startIntent: true, startAt: now, providerCreatedAt: now}
	r := hostdocker.StartReceipt{Schema: "HostContainerStartV1", DaemonID: creation.DaemonID, ContainerID: creation.ContainerID, JobSHA256: creation.JobSHA256, ObservedAt: now.Add(time.Second), ProviderAcknowledged: true, ProviderCreatedAt: now}
	if err := a.RecordStarted(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	name := "operation-" + c.record.Request.OperationID + "-" + attempt.script.ID() + ".start.result.json"
	data, err := c.root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Receipt hostdocker.StartReceipt `json:"receipt"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Receipt != r || got.Receipt.ProviderQuiescenceVerified {
		t.Fatal("incorrect start evidence")
	}
	if err := a.RecordStarted(context.Background(), r); err == nil {
		t.Fatal("start receipt overwritten")
	}
}

func TestCreationRecordRevalidationRejectsTampering(t *testing.T) {
	for _, failure := range []string{"bytes", "mode", "symlink"} {
		t.Run(failure, func(t *testing.T) {
			root, _, _, _ := fixture(t)
			name := "receipt.json"
			want := []byte(`{"schema":"synthetic"}`)
			if err := root.WriteFile(name, want, 0600); err != nil {
				t.Fatal(err)
			}
			if err := verifyContainerRecord(root, name, want); err != nil {
				t.Fatal(err)
			}
			switch failure {
			case "bytes":
				if err := root.WriteFile(name, []byte(`{"schema":"different"}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := root.Chmod(name, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := root.Rename(name, "target.json"); err != nil {
					t.Fatal(err)
				}
				if err := root.Symlink("target.json", name); err != nil {
					t.Fatal(err)
				}
			}
			if err := verifyContainerRecord(root, name, want); err == nil {
				t.Fatal("changed receipt trusted")
			}
		})
	}
}
