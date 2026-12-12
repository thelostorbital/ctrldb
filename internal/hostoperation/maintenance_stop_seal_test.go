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
)

func stoppedSealFixture(t *testing.T) (*maintenanceSession, *os.Root, *os.Root, maintenanceStopSeal) {
	t.Helper()
	s, root, dir, _ := engineStopJournalFixture(t)
	writeEngineStopFixture(t, s, 0, 3)
	_, _, last := writeEngineStopFixture(t, s, 1, 3)
	seal, err := s.draftStopSeal(priorBootID, last.RecordedAt.Add(time.Millisecond))
	if err != nil {
		t.Fatal("completed stop seal refused", err)
	}
	return s, root, dir, seal
}

func TestMaintenanceStopSealBindsCompleteJournalWithoutClearingFence(t *testing.T) {
	s, root, _, seal := stoppedSealFixture(t)
	if len(seal.Records) != 21 || seal.StoppedBootID != priorBootID || !s.validStopSeal(seal) {
		t.Fatal("stop seal omitted prerequisites or boot identity")
	}
	file, err := s.writeMaintenanceStageFile(maintenanceStopSealName, seal)
	if err != nil {
		t.Fatal(err)
	}
	s.stopSealFile = file
	if s.checkJournal() != nil || noMaintenanceFence(root) {
		t.Fatal("stop seal invalid or cleared maintenance fence")
	}
	if _, err := s.draftStopSeal(priorBootID, seal.RecordedAt); err == nil {
		t.Fatal("completed seal redrafted")
	}
	if _, err := s.writeMaintenanceStageFile(maintenanceStopSealName, seal); err == nil {
		t.Fatal("completed seal overwritten")
	}
	if s.checkJournal() != nil {
		t.Fatal("refused duplicate changed original journal")
	}
}

func TestMaintenanceStopSealRefusesChangedBindingsAndPartialEvidence(t *testing.T) {
	s, _, _, original := stoppedSealFixture(t)
	for _, fault := range []string{"operation", "authorization", "engine", "boot", "zero boot", "request hash", "request bytes", "old", "future", "missing record", "extra record", "changed record"} {
		t.Run(fault, func(t *testing.T) {
			raw, _ := json.Marshal(original)
			var bad maintenanceStopSeal
			if json.Unmarshal(raw, &bad) != nil {
				t.Fatal("clone seal")
			}
			switch fault {
			case "operation":
				bad.OperationID = "op-9999999999999999"
			case "authorization":
				bad.AuthorizationSHA256 = strings.Repeat("f", 64)
			case "engine":
				bad.EngineSHA256 = strings.Repeat("f", 64)
			case "boot":
				bad.StoppedBootID = "unknown"
			case "zero boot":
				bad.StoppedBootID = "00000000-0000-0000-0000-000000000000"
			case "request hash":
				bad.RequestSHA256 = strings.Repeat("f", 64)
			case "request bytes":
				bad.Request = append(bad.Request, ' ')
				bad.RequestSHA256 = maintenanceDigest(bad.Request)
			case "old":
				bad.RecordedAt = s.intent.CreatedAt
			case "future":
				bad.RecordedAt = time.Now().UTC().Add(time.Hour)
			case "missing record":
				delete(bad.Records, maintenancePauseIntentName)
			case "extra record":
				bad.Records["unknown.json"] = strings.Repeat("f", 64)
			case "changed record":
				bad.Records[maintenanceEngineStopNames[1][2]] = strings.Repeat("f", 64)
			}
			if s.validStopSeal(bad) {
				t.Fatal("changed stop seal accepted", fault)
			}
		})
	}
	for _, fault := range []string{"queued only", "failed engine", "missing bytes", "missing service"} {
		t.Run(fault, func(t *testing.T) {
			s, _, _, seal := stoppedSealFixture(t)
			switch fault {
			case "queued only":
				s.engineStopFiles[1][2] = nil
			case "failed engine":
				var r maintenanceEngineStopOutcomeRecord
				_ = json.Unmarshal(s.engineStopFiles[1][2].data, &r)
				r.Receipt.Result, r.Receipt.StoppedVerified = "failed", false
				s.engineStopFiles[1][2].data, _ = json.Marshal(r)
			case "missing bytes":
				s.bytesFile = nil
			case "missing service":
				s.serviceStopFiles[0][2] = nil
			}
			if _, err := s.draftStopSeal(priorBootID, seal.RecordedAt); err == nil {
				t.Fatal("partial or failed stop sealed", fault)
			}
		})
	}
}

func TestMaintenanceStopSealPinsFilesAndPreservesFence(t *testing.T) {
	for _, fault := range []string{"missing", "replacement", "content", "mode", "extra", "prior changed"} {
		t.Run(fault, func(t *testing.T) {
			s, root, dir, seal := stoppedSealFixture(t)
			file, err := s.writeMaintenanceStageFile(maintenanceStopSealName, seal)
			if err != nil {
				t.Fatal(err)
			}
			s.stopSealFile = file
			switch fault {
			case "missing":
				err = dir.Remove(maintenanceStopSealName)
			case "replacement":
				err = dir.Rename(maintenanceStopSealName, "saved")
				if err == nil {
					err = dir.WriteFile(maintenanceStopSealName, file.data, 0600)
				}
			case "content":
				err = dir.WriteFile(maintenanceStopSealName, []byte("{}"), 0600)
			case "mode":
				err = dir.Chmod(maintenanceStopSealName, 0644)
			case "extra":
				err = dir.WriteFile("unexpected.json", []byte("{}"), 0600)
			case "prior changed":
				err = dir.WriteFile(maintenanceEngineStopNames[1][2], []byte("{}"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if s.checkJournal() == nil || noMaintenanceFence(root) {
				t.Fatal("changed journal admitted or fence cleared", fault)
			}
		})
	}
}

func TestMaintenanceStopSealRequiresLiveNativeCustody(t *testing.T) {
	for _, fault := range []string{"missing custody", "canceled", "nil context"} {
		t.Run(fault, func(t *testing.T) {
			s, root, dir, _ := stoppedSealFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "canceled":
				cancel()
			case "nil context":
				ctx = nil
			}
			if digest, err := s.finishStoppedMaintenance(ctx); err == nil || digest != "" || !s.failed {
				t.Fatal("missing live authority produced stop seal")
			}
			if _, err := dir.Lstat(maintenanceStopSealName); !os.IsNotExist(err) || noMaintenanceFence(root) {
				t.Fatal("authority failure wrote seal or cleared fence")
			}
		})
	}
}
