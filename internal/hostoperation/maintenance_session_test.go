// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestMaintenanceJournalPinsIntentAndRefusesAmbiguity(t *testing.T) {
	for _, fault := range []string{"none", "missing", "replacement", "content", "mode", "extra", "directory replacement"} {
		t.Run(fault, func(t *testing.T) {
			root, _ := bootFilesFixture(t)
			if err := root.Mkdir(maintenanceDirectory, 0700); err != nil {
				t.Fatal(err)
			}
			dir, err := openMaintenanceDirectory(root)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			intent := MaintenanceIntent{Schema: "HostMaintenanceIntentV1", OperationID: "op-1111111111111111", Action: "stop", RequestSHA256: "a", AuthorizationSHA256: "b", LockGeneration: "1", AutomationRecordsSHA256: "c", CreatedAt: time.Now().UTC()}
			if err := writeStageRecord(dir, maintenanceIntentName, intent); err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(intent)
			dirInfo, err := dir.Stat(".")
			if err != nil {
				t.Fatal(err)
			}
			info, err := dir.Lstat(maintenanceIntentName)
			if err != nil {
				t.Fatal(err)
			}
			s := &maintenanceSession{root: root, directoryInfo: dirInfo, intentInfo: info, intentBytes: raw}
			if s.checkJournal() != nil || noMaintenanceFence(root) {
				t.Fatal("created fence not retained")
			}
			switch fault {
			case "missing":
				err = dir.Remove(maintenanceIntentName)
			case "replacement":
				err = dir.Rename(maintenanceIntentName, "saved")
				if err == nil {
					err = dir.WriteFile(maintenanceIntentName, raw, 0600)
				}
			case "content":
				err = dir.Chmod(maintenanceIntentName, 0700)
				if err == nil {
					err = dir.WriteFile(maintenanceIntentName, []byte("{}"), 0700)
				}
			case "mode":
				err = dir.Chmod(maintenanceIntentName, 0644)
			case "extra":
				err = dir.WriteFile("unexpected", []byte("x"), 0600)
			case "directory replacement":
				err = root.Rename(maintenanceDirectory, "maintenance.saved")
				if err == nil {
					err = root.Mkdir(maintenanceDirectory, 0700)
				}
				if err == nil {
					err = root.WriteFile("maintenance/"+maintenanceIntentName, raw, 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault == "none" {
				if s.checkJournal() != nil {
					t.Fatal("unchanged journal refused")
				}
			} else if s.checkJournal() == nil {
				t.Fatal("changed or ambiguous journal retained")
			}
			if fault == "missing" {
				if _, err := dir.Lstat(maintenanceIntentName); !os.IsNotExist(err) {
					t.Fatal("missing record reappeared")
				}
			}
		})
	}
}
