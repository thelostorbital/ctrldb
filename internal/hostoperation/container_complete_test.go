// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
)

func completionAuthorityFixture(t *testing.T, success bool) (*creationAuthority, hostdocker.CompletionReceipt, []byte) {
	t.Helper()
	c, m, now := stageFixture(t)
	staged := stageAsTestUser(t, c, m, now)
	attempt, err := c.StartStep(context.Background(), c.record.Request.Scripts[0], now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attempt.BeginDispatch(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	job := claimedJob(t, c, now)
	creation := hostdocker.CreationReceipt{Schema: "HostContainerCreationV1", DaemonID: "fictional-daemon-id", ContainerID: strings.Repeat("a", 64), JobSHA256: job.SHA256(), Name: job.Name(), ObservedAt: now}
	// Receipt tests intentionally begin at simulated post-start-intent state.
	// Actual Docker execution and production root validation remain live tests.
	a := &creationAuthority{staged: staged, attempt: attempt, job: job, created: &creation, startIntent: true, startAt: now, providerCreatedAt: now}
	start := hostdocker.StartReceipt{Schema: "HostContainerStartV1", DaemonID: creation.DaemonID, ContainerID: creation.ContainerID, JobSHA256: creation.JobSHA256, ProviderCreatedAt: now, ObservedAt: now, ProviderAcknowledged: true}
	if err := a.RecordStarted(context.Background(), start); err != nil {
		t.Fatal(err)
	}
	result := ScriptResult{Schema: "HostScriptResultV1", Script: attempt.script.ID(), OK: success, MutationAttempted: true, Outcome: "verified"}
	exit := 0
	if !success {
		result.Outcome = "requires_investigation"
		result.Reason = "runtime_failure"
		exit = 1
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	sum := sha256.Sum256(data)
	receipt := hostdocker.CompletionReceipt{Schema: "HostContainerCompletionV1", DaemonID: creation.DaemonID, ContainerID: creation.ContainerID, JobSHA256: creation.JobSHA256, ProviderCreatedAt: now, ProcessStartedAt: now, ProcessFinishedAt: now, ObservedAt: now, ExitCode: exit, StdoutSHA256: hex.EncodeToString(sum[:])}
	return a, receipt, data
}

func TestCompletionRecordsValidatedSuccessAndFailureWithoutReleasingClaim(t *testing.T) {
	for _, success := range []bool{true, false} {
		a, r, data := completionAuthorityFixture(t, success)
		if err := a.RecordCompleted(context.Background(), r, data); err != nil {
			t.Fatal(err)
		}
		if a.completed == nil || a.scriptVerified != success {
			t.Fatal("script outcome not retained accurately")
		}
		c := a.staged.claim
		for _, suffix := range []string{".result.json", ".completion.result.json"} {
			name := "operation-" + c.record.Request.OperationID + "-" + a.attempt.script.ID() + suffix
			if _, err := c.root.Lstat(name); err != nil {
				t.Fatal("missing durable evidence")
			}
		}
		if _, err := c.root.Lstat(claimName); err != nil {
			t.Fatal("completion removed claim")
		}
		if _, err := c.StartStep(context.Background(), "mdb-root-init", time.Now().UTC()); err == nil {
			t.Fatal("process exit advanced claim without cleanup")
		}
		if err := a.RecordCompleted(context.Background(), r, data); err == nil {
			t.Fatal("completion replayed")
		}
	}
}

func TestCompletionRefusesUnboundOrUnsafeEvidence(t *testing.T) {
	for _, mode := range []string{"container", "created", "restart", "exit", "digest", "quiescence", "secret output", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			a, r, data := completionAuthorityFixture(t, true)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "container":
				r.ContainerID = strings.Repeat("b", 64)
			case "created":
				r.ProviderCreatedAt = r.ProviderCreatedAt.Add(-time.Second)
			case "restart":
				r.ProcessStartedAt = r.ProcessStartedAt.Add(time.Second)
			case "exit":
				r.ExitCode = 1
			case "digest":
				r.StdoutSHA256 = strings.Repeat("c", 64)
			case "quiescence":
				r.ProviderQuiescenceVerified = true
			case "secret output":
				data = []byte(`{"password":"synthetic-secret"}`)
			case "cancel":
				cancel()
			}
			err := a.RecordCompleted(ctx, r, data)
			if err == nil || strings.Contains(err.Error(), "synthetic-secret") {
				t.Fatal("unsafe output accepted or leaked")
			}
			if a.completed != nil {
				t.Fatal("invalid completion became evidence")
			}
			c := a.staged.claim
			name := "operation-" + c.record.Request.OperationID + "-" + a.attempt.script.ID() + ".result.json"
			if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
				t.Fatal("unverified script result persisted")
			}
		})
	}
}
