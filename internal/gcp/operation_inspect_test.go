// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestOperationInspectionPreservesFailedCleanedRestoreOutcome(t *testing.T) {
	raw, err := os.ReadFile("../control/testdata/restore-review.json")
	if err != nil {
		t.Fatal(err)
	}
	review, err := provision.ParseRestoreReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	at := review.CreatedAt.Add(time.Minute)
	a, err := control.PrepareRestoreApproval(raw, review.OperationID, review.Account, digest, review.Environment, at)
	if err != nil {
		t.Fatal(err)
	}
	dir := inspectionDirectory(t)
	result := RestoreRehearsalResult{}
	outcome, _ := json.Marshal(result)
	intent := struct {
		Schema, OperationID, OutcomesSHA256 string
		RecordedAt                          time.Time
	}{"DeploymentTerminalIntentV1", review.OperationID, backupHash(outcome), at}
	terminal := struct {
		Schema, OperationID, Outcome, ReleasedSHA256 string
		Released                                     control.ProviderObjectDescriptorV1
		Result                                       RestoreRehearsalResult
		CompletedAt                                  time.Time
	}{"RestoreRehearsalCompletionV1", review.OperationID, "failed-cleaned", strings.Repeat("a", 64), control.ProviderObjectDescriptorV1{Generation: 123, Size: 100, TimeCreated: at}, result, at}
	prefix := "deployment-operation-" + review.OperationID
	for name, value := range map[string]any{"deployment-approval-" + review.OperationID + ".json": json.RawMessage(a.JSON()), prefix + ".deployment-terminal-intent.json": intent, prefix + ".deployment-terminal-result.json": terminal} {
		encoded, _ := json.Marshal(value)
		if os.WriteFile(filepath.Join(dir.Path(), name), encoded, 0600) != nil {
			t.Fatal("write")
		}
	}
	got, err := InspectOperation(context.Background(), dir, review.OperationID, at.Add(time.Second))
	if err != nil || got.State != "historical-terminal-recorded" || got.RecordedOutcome != "failed-cleaned" {
		t.Fatal(got, err)
	}
	terminal.Outcome = "verified"
	encoded, _ := json.Marshal(terminal)
	if os.WriteFile(filepath.Join(dir.Path(), prefix+".deployment-terminal-result.json"), encoded, 0600) != nil {
		t.Fatal("write")
	}
	got, err = InspectOperation(context.Background(), dir, review.OperationID, at.Add(time.Second))
	if err != nil || got.State != "invalid-evidence" {
		t.Fatal("empty successful restore accepted", got, err)
	}
}

func inspectionDirectory(t *testing.T) control.StateDirectory {
	t.Helper()
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(path, 0700) != nil {
		t.Fatal("private directory")
	}
	d, err := control.NewStateDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestOperationInspectionTeardownRequiresEveryReviewedOutcome(t *testing.T) {
	raw, err := os.ReadFile("../control/testdata/restore-review.json")
	if err != nil {
		t.Fatal(err)
	}
	source, err := provision.ParseRestoreReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	at := source.CreatedAt
	review := provision.TeardownReview{Schema: "TeardownReviewV1", Class: "disposable", Account: source.Account, Project: source.Project, ProjectNumber: source.ProjectNumber, Environment: source.Environment, ApplyOperationID: source.ApplyOperationID, ApplyApprovalSHA256: source.ApplyApprovalSHA256, ApplyApprovedAt: source.ApplyApprovedAt, ApplyPlan: source.ApplyPlan, OperationID: "op-3333333333333333", CreatedAt: at, ValidUntil: at.Add(provision.TeardownReviewValidity), Resources: []provision.TeardownResource{{Kind: "compute-firewall-application", Step: "application-firewall", Name: "ctrldb-test-app", ID: "111"}}, Retained: []provision.TeardownRetained{{Name: "example-control", Reason: "permanent"}}}
	review.Resources = append(review.Resources,
		provision.TeardownResource{Kind: "compute-instance-protection", Step: "instance-protection", Name: "ctrldb-test", ID: "222", Location: "us-central1-a", Created: "2026-10-07T00:00:00Z"},
		provision.TeardownResource{Kind: "compute-instance", Step: "instance", Name: "ctrldb-test", ID: "222", Location: "us-central1-a", Created: "2026-10-07T00:00:00Z"})
	raw, err = json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	a, err := control.PrepareTeardownApproval(raw, review.OperationID, review.Account, digest, review.Environment, at)
	if err != nil {
		t.Fatal(err)
	}
	dir := inspectionDirectory(t)
	outcomes := []TeardownOutcome{{Step: "application-firewall", Kind: "compute-firewall-application", Name: "ctrldb-test-app", State: "deleted"}}
	outcomes = append(outcomes, TeardownOutcome{Step: "instance-protection", Kind: "compute-instance-protection", Name: "ctrldb-test", State: "protection-disabled"}, TeardownOutcome{Step: "instance", Kind: "compute-instance", Name: "ctrldb-test", State: "deleted"})
	for _, fault := range []string{"valid", "already-disabled", "missing", "wrong-state", "wrong-resource", "protection-deleted", "instance-disabled"} {
		out := append([]TeardownOutcome(nil), outcomes...)
		switch fault {
		case "already-disabled":
			out[1].State = "already-disabled"
		case "protection-deleted":
			out[1].State = "deleted"
		case "instance-disabled":
			out[2].State = "protection-disabled"
		case "missing":
			out = nil
		case "wrong-state":
			out[0].State = "unknown"
		case "wrong-resource":
			out[0].Name = "ctrldb-other"
		}
		encoded, _ := json.Marshal(out)
		intent := struct {
			Schema, OperationID, OutcomesSHA256 string
			RecordedAt                          time.Time
		}{"DeploymentTerminalIntentV1", review.OperationID, backupHash(encoded), at}
		terminal := struct {
			Schema, OperationID, ReleasedSHA256 string
			Released                            control.ProviderObjectDescriptorV1
			Outcomes                            []TeardownOutcome
			CompletedAt                         time.Time
		}{"DeploymentTeardownCompletionV1", review.OperationID, strings.Repeat("a", 64), control.ProviderObjectDescriptorV1{Generation: 123, Size: 100, TimeCreated: at}, out, at}
		prefix := "deployment-operation-" + review.OperationID
		for name, value := range map[string]any{"deployment-approval-" + review.OperationID + ".json": json.RawMessage(a.JSON()), prefix + ".deployment-terminal-intent.json": intent, prefix + ".deployment-terminal-result.json": terminal} {
			encoded, _ := json.Marshal(value)
			if os.WriteFile(filepath.Join(dir.Path(), name), encoded, 0600) != nil {
				t.Fatal("write")
			}
		}
		got, err := InspectOperation(context.Background(), dir, review.OperationID, at.Add(time.Second))
		want := "invalid-evidence"
		if fault == "valid" || fault == "already-disabled" {
			want = "historical-terminal-recorded"
		}
		if err != nil || got.State != want {
			t.Fatal(fault, got, err)
		}
	}
}

func TestOperationInspectionPreservesIncompleteEvidenceWithoutContents(t *testing.T) {
	dir := inspectionDirectory(t)
	op := "op-1111111111111111"
	files := map[string][]byte{
		"deployment-network-" + op + ".intent.json":  []byte(`{"private":"SYNTHETIC_SECRET"}`),
		"deployment-network-" + op + ".result.json":  {},
		"deployment-network-" + op + "2.result.json": []byte(`{}`),
		".pending-publish":                           []byte("private"),
	}
	for name, raw := range files {
		if os.WriteFile(filepath.Join(dir.Path(), name), raw, 0600) != nil {
			t.Fatal("write fixture")
		}
	}
	r, err := InspectOperation(context.Background(), dir, op, time.Now().UTC())
	if err != nil || r.State != "invalid-evidence" || len(r.Records) != 2 || r.IgnoredEntries != 1 || r.UnattributedRecords != 1 || r.ProviderObserved || r.ResumeAuthorized || r.ReleaseAuthorized || r.DeletionAuthorized {
		t.Fatal(r, err)
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), "SYNTHETIC_SECRET") {
		t.Fatal("record body escaped")
	}
	for name, original := range files {
		current, err := os.ReadFile(filepath.Join(dir.Path(), name))
		if err != nil || string(current) != string(original) {
			t.Fatal("inspection modified evidence")
		}
	}
}

func TestOperationInspectionTerminalRequiresMatchingIntent(t *testing.T) {
	dir, op, at := statusRecordsFixture(t)
	r, err := readStatusRecords(dir, op, at)
	if err != nil {
		t.Fatal(err)
	}
	intent := struct {
		Schema, OperationID, SessionSHA256 string
		Dependencies                       json.RawMessage
		RecordedAt                         time.Time
	}{"DeploymentTerminalIntentV1", op, r.completion.SessionSHA256, r.completion.Dependencies, r.completion.CompletedAt}
	file := filepath.Join(dir.Path(), "deployment-storage-admission-"+op+".deployment-terminal-intent.json")
	for _, fault := range []string{"missing", "valid", "hash", "future", "duplicate", "uncertain"} {
		t.Run(fault, func(t *testing.T) {
			i := intent
			if fault == "hash" {
				i.SessionSHA256 = strings.Repeat("d", 64)
			}
			if fault == "future" {
				i.RecordedAt = at.Add(time.Hour)
			}
			raw, _ := json.Marshal(i)
			if fault == "duplicate" {
				raw = append([]byte(`{"Schema":"DeploymentTerminalIntentV1",`), raw[1:]...)
			}
			if fault != "missing" && os.WriteFile(file, raw, 0600) != nil {
				t.Fatal("write")
			}
			if fault == "uncertain" && os.WriteFile(filepath.Join(dir.Path(), "deployment-storage-admission-"+op+".deployment-terminal-uncertain.json"), []byte(`{"Schema":"DeploymentTerminalUncertainV1"}`), 0600) != nil {
				t.Fatal("write")
			}
			got, err := InspectOperation(context.Background(), dir, op, at)
			want := "invalid-evidence"
			if fault == "valid" {
				want = "historical-terminal-recorded"
			}
			if fault == "uncertain" {
				want = "release-uncertain"
			}
			if err != nil || got.State != want || got.ReleaseAuthorized {
				t.Fatal(got, err)
			}
		})
	}
}

func TestOperationInspectionHashNamedLockJournalBinding(t *testing.T) {
	dir := inspectionDirectory(t)
	target := deploymentLockInsertTargetFixture(t)
	lock, err := control.ParseLockRecordV2(target.Content)
	if err != nil {
		t.Fatal(err)
	}
	base := "deployment-lock-" + strings.Repeat("a", 64)
	raw, _ := json.Marshal(struct {
		Schema                 string
		Target                 sdkDeploymentLockInsertTarget
		IntendedAt, ValidUntil time.Time
	}{"DeploymentLockWriteIntentV1", target, *lock.AcquiredAt, *lock.LeaseUntil})
	for name, data := range map[string][]byte{base + ".intent.json": raw, base + ".response.json": []byte(`{"Response":"private"}`)} {
		if os.WriteFile(filepath.Join(dir.Path(), name), data, 0600) != nil {
			t.Fatal("write")
		}
	}
	r, err := InspectOperation(context.Background(), dir, lock.OperationID, *lock.LeaseUntil)
	if err != nil || len(r.Records) != 2 || r.UnattributedRecords != 0 || r.State != "incomplete" {
		t.Fatal(r, err)
	}
}

func TestOperationSnapshotRejectsReplacementAndCancellation(t *testing.T) {
	for _, fault := range []string{"content", "replacement", "new-entry", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			dir := inspectionDirectory(t)
			file := filepath.Join(dir.Path(), "deployment-example.json")
			if os.WriteFile(file, []byte(`{}`), 0600) != nil {
				t.Fatal("write")
			}
			s, err := openOperationSnapshot(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "content":
				if os.WriteFile(file, []byte(`[]`), 0600) != nil {
					t.Fatal("write")
				}
			case "replacement":
				if os.WriteFile(file+".new", []byte(`{}`), 0600) != nil || os.Rename(file+".new", file) != nil {
					t.Fatal("replace")
				}
			case "new-entry":
				if os.WriteFile(filepath.Join(dir.Path(), "new"), nil, 0600) != nil {
					t.Fatal("write")
				}
			case "cancel":
				cancel()
			}
			if s.unchanged(ctx) {
				t.Fatal("changed evidence accepted")
			}
		})
	}
}

func TestOperationSnapshotRejectsUnsafeFiles(t *testing.T) {
	for _, fault := range []string{"symlink", "public", "directory", "oversize"} {
		t.Run(fault, func(t *testing.T) {
			dir := inspectionDirectory(t)
			file := filepath.Join(dir.Path(), "deployment-example.json")
			switch fault {
			case "symlink":
				if os.Symlink("missing", file) != nil {
					t.Fatal("symlink")
				}
			case "public":
				if os.WriteFile(file, []byte(`{}`), 0644) != nil {
					t.Fatal("write")
				}
			case "directory":
				if os.Mkdir(file, 0700) != nil {
					t.Fatal("mkdir")
				}
			case "oversize":
				f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY, 0600)
				if err != nil {
					t.Fatal(err)
				}
				err = f.Truncate(operationSnapshotFileLimit + 1)
				if f.Close() != nil || err != nil {
					t.Fatal("truncate")
				}
			}
			if s, err := openOperationSnapshot(context.Background(), dir); err == nil {
				s.close()
				t.Fatal("unsafe file accepted")
			}
		})
	}
}
