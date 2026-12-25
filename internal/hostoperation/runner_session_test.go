// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"os"
	"strings"
	"testing"
	"time"
)

func runnerAuthorityFixture(t *testing.T) *runnerStartAuthority {
	t.Helper()
	root, input, release, pin, client := listenerFixture(t)
	listener, err := input.listenController(context.Background(), root, release, "0.1.1-dev", pin, client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(listener.Close)
	spec, err := hostsystemd.NewRunnerSpec(input.StackDirectory(), input.BundleSHA256(), pin, input.input.Request.OperationID, input.input.Request.ExpiresAt, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return &runnerStartAuthority{listener: listener, input: input, releaseKey: release, version: "0.1.1-dev", pin: pin, spec: spec, client: client, records: map[string]enrollmentFileRecord{}}
}
func TestRunnerStartAuthorityRecordsExactLineage(t *testing.T) {
	a := runnerAuthorityFixture(t)
	ctx := context.Background()
	if err := a.BeforeRunner(ctx, a.spec.SHA256(), ":1.42", a.spec.Unit()); err != nil {
		t.Fatal(err)
	}
	queued := hostsystemd.RunnerStartReceipt{Schema: "HostRunnerStartV1", RunnerSHA256: a.spec.SHA256(), Manager: ":1.42", Unit: a.spec.Unit(), JobID: 44, JobPath: fmtRunnerJob(44), ObservedAt: time.Now().UTC()}
	if err := a.RecordRunnerQueued(ctx, queued); err != nil {
		t.Fatal(err)
	}
	completed := queued
	completed.Result = "done"
	completed.RunningVerified = true
	completed.MainPID = 321
	completed.InvocationID = strings.Repeat("a", 32)
	completed.ObservedAt = time.Now().UTC()
	if err := a.RecordRunnerCompleted(ctx, completed); err != nil {
		t.Fatal(err)
	}
	if err := a.Revalidate(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := readEnrollmentFile(a.listener.root, "runner-start.result.json", 8192)
	if err != nil {
		t.Fatal(err)
	}
	var got hostsystemd.RunnerStartReceipt
	if json.Unmarshal(raw, &got) != nil || got != completed {
		t.Fatal("completion differs")
	}
	if err := a.RecordRunnerQueued(ctx, queued); err == nil {
		t.Fatal("queued receipt replayed")
	}
	if err := a.RecordRunnerCompleted(ctx, completed); err == nil {
		t.Fatal("completion overwritten")
	}
	if _, err := a.listener.root.Lstat(claimName); !os.IsNotExist(err) {
		t.Fatal("launcher created execution claim", err)
	}
	// Identical bytes on a different inode still lose original journal custody.
	if err := a.listener.root.Rename("runner-start.result.json", "original-result.json"); err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentFile(a.listener.root, "runner-start.result.json", raw); err != nil {
		t.Fatal(err)
	}
	if err := a.Revalidate(ctx); err == nil {
		t.Fatal("replacement journal adopted")
	}
}
func TestRunnerStartAuthorityRefusesBeforeIntent(t *testing.T) {
	for _, fault := range []string{"spec", "manager", "unit", "input", "completion", "listener completion", "socket", "claim", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			a := runnerAuthorityFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			digest, manager, unit := a.spec.SHA256(), ":1.42", a.spec.Unit()
			switch fault {
			case "spec":
				digest = strings.Repeat("0", 64)
			case "manager":
				manager = "org.freedesktop.systemd1"
			case "unit":
				unit = "foreign.service"
			case "input":
				if err := a.listener.root.Chmod("operation-input.json", 0644); err != nil {
					t.Fatal(err)
				}
			case "completion":
				if err := a.listener.root.Remove("controller-enrollment.result.json"); err != nil {
					t.Fatal(err)
				}
			case "listener completion":
				if err := a.listener.root.Remove("controller-listener.result.json"); err != nil {
					t.Fatal(err)
				}
			case "socket":
				if err := a.listener.root.Chmod("controller.sock", 0666); err != nil {
					t.Fatal(err)
				}
			case "claim":
				if err := writeEnrollmentFile(a.listener.root, claimName, []byte("existing")); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				cancel()
			}
			if err := a.BeforeRunner(ctx, digest, manager, unit); err == nil {
				t.Fatal("invalid launch intent accepted")
			}
			if _, err := a.listener.root.Lstat("runner-start.intent.json"); !os.IsNotExist(err) {
				t.Fatal("refusal wrote intent", err)
			}
		})
	}
}
func TestRunnerStartAuthorityPreservesKnownOutcomeAfterCancellation(t *testing.T) {
	a := runnerAuthorityFixture(t)
	if err := a.BeforeRunner(context.Background(), a.spec.SHA256(), ":1.42", a.spec.Unit()); err != nil {
		t.Fatal(err)
	}
	queued := hostsystemd.RunnerStartReceipt{Schema: "HostRunnerStartV1", RunnerSHA256: a.spec.SHA256(), Manager: ":1.42", Unit: a.spec.Unit(), JobID: 44, JobPath: fmtRunnerJob(44), ObservedAt: time.Now().UTC()}
	a.listener.Close()
	if err := a.RecordRunnerQueued(context.Background(), queued); err != nil {
		t.Fatal("lost known job after cancellation", err)
	}
	wrong := queued
	wrong.JobID++
	wrong.Result = "failed"
	if err := a.RecordRunnerCompleted(context.Background(), wrong); err == nil {
		t.Fatal("foreign job completion recorded")
	}
	completed := queued
	completed.Result = "failed"
	completed.ObservedAt = time.Now().UTC()
	if err := a.RecordRunnerCompleted(context.Background(), completed); err != nil {
		t.Fatal("lost failure receipt", err)
	}
	if err := a.Revalidate(context.Background()); err == nil {
		t.Fatal("closed listener restored launch authority")
	}
}
