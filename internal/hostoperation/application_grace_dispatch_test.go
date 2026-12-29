// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"os"
	"strings"
	"testing"
	"time"
)

func TestApplicationGraceDispatchDeferralAndTerminalAreDurable(t *testing.T) {
	root, scope, at := graceHistoryFixture(t)
	ctx := context.Background()
	j, err := loadApplicationGraceDispatchJournal(root, scope, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{"grace-period", "recent-use", "history-warmup"} {
		at = at.Add(time.Second)
		if err := j.begin(ctx, root, at); err != nil {
			t.Fatal(err)
		}
		if j.begin(ctx, root, at) == nil {
			t.Fatal("duplicate dispatch")
		}
		if err := j.finish(root, "deferred", reason, nil, at); err != nil {
			t.Fatal(err)
		}
		j, err = loadApplicationGraceDispatchJournal(root, scope, at)
		if err != nil {
			t.Fatal("restart", err)
		}
	}
	at = at.Add(time.Second)
	if j.begin(ctx, root, at) != nil || j.finish(root, "scope-ended", "scope-ended", nil, at) != nil {
		t.Fatal("terminal record")
	}
	j, err = loadApplicationGraceDispatchJournal(root, scope, at)
	if err != nil || !j.terminal {
		t.Fatal("terminal lost", err)
	}
	if j.begin(ctx, root, at.Add(time.Hour)) == nil {
		t.Fatal("consumed scope resurrected")
	}
}
func graceDispatchReaped(scope applicationGraceHistoryScope, at time.Time) hostmongo.ApplicationGraceReaped {
	old := hostmongo.ApplicationUserState{User: scope.User, AuthDB: "admin", UserID: scope.UserID, OperationID: "op-1111111111111111", State: "active", DocumentSHA256: strings.Repeat("a", 64), ObservedAt: at}
	next := old
	next.User = "app-b"
	next.UserID = strings.Repeat("b", 32)
	i := hostmongo.ApplicationGraceReapIntent{ConfigurationSHA256: strings.Repeat("c", 64), ReplicaSet: scope.ReplicaSet, MemberDNS: scope.Node, RotationOperationID: "op-2222222222222222", LockAfter: at.Add(-time.Hour), Old: old, New: next, StartedAt: at}
	old.State = "authorizationLocked"
	old.DocumentSHA256 = strings.Repeat("d", 64)
	return hostmongo.ApplicationGraceReaped{Intent: i, Old: old, New: next}
}
func TestApplicationGraceDispatchCannotReplayInterruptedMutation(t *testing.T) {
	for _, stage := range []string{"dispatch", "mutation", "terminal", "completed"} {
		t.Run(stage, func(t *testing.T) {
			root, scope, at := graceHistoryFixture(t)
			ctx := context.Background()
			j, err := loadApplicationGraceDispatchJournal(root, scope, at)
			if err != nil {
				t.Fatal(err)
			}
			if j.begin(ctx, root, at) != nil {
				t.Fatal("begin")
			}
			r := graceDispatchReaped(scope, at)
			if stage != "dispatch" && j.beforeMutation(ctx, root, r.Intent) != nil {
				t.Fatal("mutation")
			}
			if stage == "terminal" || stage == "completed" {
				if j.finish(root, "locked", "locked", &r, at) != nil {
					t.Fatal("finish")
				}
				if stage == "terminal" && root.Remove(graceDispatchName(1, "result")) != nil {
					t.Fatal("lost result")
				}
			}
			restored, err := loadApplicationGraceDispatchJournal(root, scope, at.Add(time.Hour))
			if stage == "completed" {
				if err != nil || !restored.terminal || restored.begin(ctx, root, at.Add(time.Hour)) == nil {
					t.Fatal("completed lock replayed", err)
				}
			} else if err == nil || restored != nil {
				t.Fatal("interrupted attempt resumed", stage)
			}
		})
	}
}
func TestApplicationGraceDispatchRefusesChangedReceipts(t *testing.T) {
	for _, fault := range []string{"scope", "chain", "partial", "unknown", "missing", "mode", "symlink", "replaced", "future", "terminal-only", "terminal-with-deferral", "mutation-with-deferral"} {
		t.Run(fault, func(t *testing.T) {
			root, scope, at := graceHistoryFixture(t)
			ctx := context.Background()
			j, err := loadApplicationGraceDispatchJournal(root, scope, at)
			if err != nil {
				t.Fatal(err)
			}
			if j.begin(ctx, root, at) != nil || j.finish(root, "deferred", "recent-use", nil, at) != nil {
				t.Fatal("fixture")
			}
			name := graceDispatchName(1, "result")
			raw := j.files[name].data
			switch fault {
			case "scope":
				scope.UserID = strings.Repeat("e", 32)
			case "chain":
				var r applicationGraceDispatchResult
				_ = json.Unmarshal(raw, &r)
				r.DispatchSHA256 = strings.Repeat("e", 64)
				raw, _ = json.Marshal(r)
				err = root.WriteFile(name, raw, 0600)
			case "partial":
				err = root.WriteFile(name, []byte(`{"schema":`), 0600)
			case "unknown":
				err = root.WriteFile("foreign", []byte(`{}`), 0600)
			case "missing":
				err = root.Remove(name)
			case "mode":
				err = root.Chmod(name, 0644)
			case "symlink":
				err = root.Rename(name, "saved")
				if err == nil {
					err = root.Symlink("saved", name)
				}
			case "replaced":
				err = root.Rename(name, "saved")
				if err == nil {
					err = root.WriteFile(name, raw, 0600)
				}
			case "future":
				var r applicationGraceDispatchResult
				_ = json.Unmarshal(raw, &r)
				r.RecordedAt = at.Add(time.Hour)
				raw, _ = json.Marshal(r)
				err = root.WriteFile(name, raw, 0600)
			case "terminal-only", "terminal-with-deferral":
				terminal := applicationGraceTerminalRecord{"HostApplicationGraceTerminalV1", scope, maintenanceDigest(j.files[graceDispatchName(1, "dispatch")].data), "scope-ended", at}
				raw, _ = json.Marshal(terminal)
				err = root.WriteFile("terminal.json", raw, 0600)
				if fault == "terminal-only" {
					if root.Remove(name) != nil || root.Remove(graceDispatchName(1, "dispatch")) != nil {
						t.Fatal("remove fixture")
					}
				}
			case "mutation-with-deferral":
				raw, _ = json.Marshal(graceDispatchReaped(scope, at).Intent)
				err = root.WriteFile(graceDispatchName(1, "mutation"), raw, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault != "scope" && j.check(root) == nil {
				t.Fatal("retained drift accepted")
			}
			if _, err := loadApplicationGraceDispatchJournal(root, scope, at); err == nil {
				t.Fatal("invalid history restored", fault)
			}
		})
	}
}
func TestApplicationGraceDispatchCancellationDoesNotLoseKnownTerminal(t *testing.T) {
	root, scope, at := graceHistoryFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	j, err := loadApplicationGraceDispatchJournal(root, scope, at)
	if err != nil {
		t.Fatal(err)
	}
	if j.begin(ctx, root, at) == nil {
		t.Fatal("cancelled begin")
	}
	if _, err := root.Lstat(graceDispatchName(1, "dispatch")); !os.IsNotExist(err) {
		t.Fatal("cancelled begin wrote")
	}
	if j.begin(context.Background(), root, at) != nil {
		t.Fatal("begin")
	}
	if j.finish(root, "scope-ended", "scope-ended", nil, at) != nil {
		t.Fatal("outcome lost on cancellation")
	}
	restored, err := loadApplicationGraceDispatchJournal(root, scope, at)
	if err != nil || !restored.terminal {
		t.Fatal("terminal lost", err)
	}
}

func TestApplicationGraceDispatchBlocksOtherNativeActorsUntilComplete(t *testing.T) {
	root, scope, at := graceHistoryFixture(t)
	if !graceDispatchesQuiescent(root) {
		t.Fatal("absent worker blocked existing hosts")
	}
	if root.Mkdir(graceWorkerDirectory, 0700) != nil {
		t.Fatal("parent")
	}
	for _, name := range []string{"connections", "dispatches"} {
		if root.Mkdir(graceWorkerDirectory+"/"+name, 0700) != nil {
			t.Fatal("child")
		}
	}
	dirs, err := openGraceWorkerDirectories(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dirs.close()
	before, err := observeCompletedGraceDispatches(root, at)
	if err != nil || before == "" {
		t.Fatal("empty prepared worker", err)
	}
	desired := automationRecordsDesired(t)
	original, err := observeCompletedAutomationRecords(root, desired, at)
	if err != nil {
		t.Fatal(err)
	}
	j, err := loadApplicationGraceDispatchJournal(dirs.dispatches, scope, at)
	if err != nil {
		t.Fatal(err)
	}
	if j.begin(context.Background(), dirs.dispatches, at) != nil {
		t.Fatal("begin")
	}
	if graceDispatchesQuiescent(root) {
		t.Fatal("pending worker permitted native handoff")
	}
	if _, err := observeCompletedAutomationRecords(root, desired, at); err == nil {
		t.Fatal("backup-only history hid unknown grace dispatch")
	}
	if j.finish(dirs.dispatches, "deferred", "history-warmup", nil, at) != nil {
		t.Fatal("finish")
	}
	after, err := observeCompletedGraceDispatches(root, at)
	if err != nil || after == before {
		t.Fatal("completion not bound", err)
	}
	completed, err := observeCompletedAutomationRecords(root, desired, at)
	if err != nil || completed.Digest == original.Digest || completed.CompletedRuns != original.CompletedRuns {
		t.Fatal("combined history binding", err)
	}
	if !graceDispatchesQuiescent(root) {
		t.Fatal("completed deferral blocks handoff")
	}
}
