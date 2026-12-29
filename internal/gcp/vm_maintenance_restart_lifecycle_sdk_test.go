// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestOriginalVMRestartLifecycleThroughSDK(t *testing.T) {
	runMaintenancePreviewSDK(t, 1, true, "none-release")
}

func TestOriginalVMRestartLifecycleRetainsOwnerOnCorruptDRThroughSDK(t *testing.T) {
	runMaintenancePreviewSDK(t, 1, true, "corrupt-recovered-dr-release")
}

func TestOriginalVMRestartLifecyclePreservesUncertainReleaseThroughSDK(t *testing.T) {
	runMaintenancePreviewSDK(t, 1, true, "maintenance-release-uncertain-release")
}

func TestOriginalVMRestartLifecycleRejectsJournalDriftBeforeReleaseThroughSDK(t *testing.T) {
	runMaintenancePreviewSDK(t, 1, true, "maintenance-release-tamper-release")
}

func tamperCompletedMaintenanceJournal(t *testing.T, directory string) bool {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), "-host.restart-completed.json") {
			continue
		}
		path := filepath.Join(directory, strings.TrimSuffix(entry.Name(), ".restart-completed.json")+"-resume.completed.json")
		raw, err := os.ReadFile(path)
		if err != nil || os.WriteFile(path, append(raw, '\n'), 0600) != nil {
			t.Fatal("could not inject completed journal drift", err)
		}
		return true
	}
	return false
}

func maintenanceControllerReleaseCheck(t *testing.T, s *storageFactorySDKState, r sdkDeploymentLockInsertTarget, record control.LockRecordV2) {
	t.Helper()
	if !slices.Contains(s.Events, "maintenance-start") || slices.Contains(s.Events, "maintenance-release") {
		t.Fatal("premature or repeated maintenance release")
	}
	pinned := objectURL(r.Bucket, r.Object) + "#" + strconv.FormatUint(r.ExpectedGeneration, 10)
	raw, err := os.ReadFile(filepath.Join(s.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
	held, parseErr := control.ParseLockRecordV2(raw)
	if err != nil || parseErr != nil || held.State != control.LockStateHeld {
		t.Fatal("maintenance release without original held owner")
	}
	expected, err := control.ReleasedLockRecordV2(held, record.CLIVersion)
	if err != nil || expected.RecordSHA256 != record.RecordSHA256 {
		t.Fatal("foreign maintenance release")
	}
	completed, err := os.ReadFile(filepath.Join(s.MaintenanceDirectory, "deployment-vm-maintenance-"+held.OperationID+"-host.restart-completed.json"))
	var completion struct{ Schema string }
	if err != nil || json.Unmarshal(completed, &completion) != nil || completion.Schema != "OriginalVMRestartCompletedV1" {
		t.Fatal("release before durable restart completion", err)
	}
	intentRaw, err := os.ReadFile(filepath.Join(s.MaintenanceDirectory, "deployment-operation-"+held.OperationID+".deployment-terminal-intent.json"))
	var intent struct{ Schema, OperationID, OutcomesSHA256 string }
	outcomes, _ := json.Marshal(OriginalVMRestartResult{OperationID: held.OperationID, Completion: completed})
	if err != nil || json.Unmarshal(intentRaw, &intent) != nil || intent.Schema != "DeploymentTerminalIntentV1" ||
		intent.OperationID != held.OperationID || intent.OutcomesSHA256 != backupHash(outcomes) {
		t.Fatal("release without exact terminal intent", err)
	}
}
