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
)

// This is synthetic provider evidence for the filesystem/inspection tests.
// Real resize dispatch and readback are exercised in disk_resize_journal_test.
func growthInspectionResizeRecords(t *testing.T, j *diskResizeJournal, at, until time.Time) {
	t.Helper()
	target := j.target
	zone := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/zones/" + target.Zone
	raw := growthSourceJSON(t, map[string]any{
		"id": "3001", "name": "operation-example", "kind": "compute#operation", "selfLink": zone + "/operations/operation-example", "zone": zone,
		"targetId": target.DiskID, "targetLink": zone + "/disks/" + target.DiskName, "clientOperationId": target.RequestID, "user": target.Account,
		"operationType": "resize", "status": "DONE", "progress": 100, "insertTime": at, "startTime": at, "endTime": at,
	})
	submitted, err := parseDiskResizeSubmission(raw, target, at, at)
	if err != nil {
		t.Fatal(err)
	}
	j.submitted = &submitted
	if err := j.write("response", struct {
		Schema                           string
		Response                         []byte
		TransportSucceeded, ContextEnded bool
		DispatchedAt, ReceivedAt         time.Time
	}{"DiskResizeResponseV1", raw, true, false, at, at}); err != nil {
		t.Fatal(err)
	}
	if err := j.write("outcome", struct {
		Schema                              string
		Operation                           json.RawMessage
		CapacityVerified                    bool
		Host                                HostDiskTarget
		Boot, Data                          HostDiskCapacity
		ObservedAt, CompletedAt, ValidUntil time.Time
	}{"DiskGrowthResizeOutcomeV1", raw, true, j.host, j.boot, HostDiskCapacity{target.NewSizeGiB, j.oldData.Type}, at, at, until}); err != nil {
		t.Fatal(err)
	}
	if err := j.write("verified", struct {
		Schema, OutcomeSHA256  string
		VerifiedAt, ValidUntil time.Time
	}{"DiskGrowthResizeVerifiedV1", backupHash(j.records["outcome"].data), at, until}); err != nil {
		t.Fatal(err)
	}
}

// Called with records from the real filesystem stage and real ownership
// manager release; only upstream cloud and credential evidence is synthetic.
func checkGrowthOperationInspection(t *testing.T, directory control.StateDirectory, a control.DeploymentApproval, at time.Time) {
	t.Helper()
	op := a.Scope().OperationID
	prefix := "deployment-operation-" + op
	terminalName := prefix + ".deployment-terminal-result.json"
	intentName := prefix + ".deployment-terminal-intent.json"
	files, err := os.ReadDir(directory.Path())
	if err != nil {
		t.Fatal(err)
	}
	originals := map[string][]byte{}
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(directory.Path(), f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		originals[f.Name()] = raw
	}
	for _, fault := range []string{"none", "expired approval", "missing terminal", "missing intent", "uncertain", "missing resize", "missing receipt", "missing readback", "foreign disk", "wrong size", "invalid geometry", "returned release flag", "wrong resize hash", "wrong filesystem hash", "duplicate terminal field", "future completion", "foreign operation"} {
		t.Run("inspection "+fault, func(t *testing.T) {
			dir := inspectionDirectory(t)
			data := map[string][]byte{}
			for name, raw := range originals {
				data[name] = raw
			}
			observed := at
			want := "invalid-evidence"
			if fault == "none" || fault == "expired approval" {
				want = "historical-terminal-recorded"
			}
			if fault == "expired approval" {
				observed = a.ValidUntil().Add(time.Hour)
			}
			if fault == "missing terminal" {
				delete(data, terminalName)
				want = "release-uncertain"
			}
			if fault == "missing intent" {
				delete(data, intentName)
			}
			if fault == "uncertain" {
				data[prefix+".deployment-terminal-uncertain.json"] = []byte(`{"Schema":"DeploymentTerminalUncertainV1"}`)
				want = "release-uncertain"
			}
			if fault == "missing resize" {
				delete(data, "deployment-disk-growth-"+op+"-resize.verified.json")
			}
			if fault == "missing receipt" {
				delete(data, "deployment-disk-growth-"+op+"-filesystem.receipt.json")
			}
			if fault == "missing readback" {
				delete(data, "deployment-disk-growth-"+op+"-filesystem.readback.json")
			}
			if fault == "duplicate terminal field" {
				data[terminalName] = append([]byte(`{"Schema":"DeploymentDiskGrowthCompletionV1",`), data[terminalName][1:]...)
			}
			switch fault {
			case "foreign disk", "wrong size", "invalid geometry", "returned release flag", "wrong resize hash", "wrong filesystem hash", "future completion", "foreign operation":
				var terminal deploymentDiskGrowthCompletionRecord
				if json.Unmarshal(data[terminalName], &terminal) != nil {
					t.Fatal("terminal fixture")
				}
				switch fault {
				case "foreign disk":
					terminal.Outcome.DiskID = "99999"
				case "wrong size":
					terminal.Outcome.NewSizeGiB++
				case "invalid geometry":
					terminal.Outcome.Receipt.DataBlocks--
				case "returned release flag":
					terminal.Outcome.Released = true
				case "wrong resize hash":
					terminal.Outcome.ResizeSHA256 = strings.Repeat("f", 64)
				case "wrong filesystem hash":
					terminal.Outcome.FilesystemSHA256 = strings.Repeat("f", 64)
				case "future completion":
					terminal.CompletedAt = at.Add(time.Hour)
				case "foreign operation":
					terminal.OperationID = "op-1111111111111111"
				}
				data[terminalName] = growthSourceJSON(t, terminal)
				// Keep the outer intent hash consistent: the inspector must check
				// the actual result against the review and stage records too.
				var intent map[string]any
				if json.Unmarshal(data[intentName], &intent) != nil {
					t.Fatal("intent fixture")
				}
				intent["OutcomesSHA256"] = backupHash(growthSourceJSON(t, terminal.Outcome))
				data[intentName] = growthSourceJSON(t, intent)
			}
			for name, raw := range data {
				if err := os.WriteFile(filepath.Join(dir.Path(), name), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := InspectOperation(context.Background(), dir, op, observed)
			if err != nil || got.State != want || got.WorkflowID != a.WorkflowID() || got.ProviderObserved || got.ResumeAuthorized || got.ReleaseAuthorized || got.DeletionAuthorized {
				t.Fatal(fault, got, err)
			}
			if want == "historical-terminal-recorded" && got.RecordedOutcome != "verified" {
				t.Fatal("missing verified outcome")
			}
			if fault == "expired approval" && got.ApprovalState != "expired" {
				t.Fatal("inspection renewed approval")
			}
		})
	}
}
