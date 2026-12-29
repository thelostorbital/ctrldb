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

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func TestMaintenancePauseAcceptsFreshReadOfUnchangedConfiguration(t *testing.T) {
	_, _, _, record, _ := pauseJournalFixture(t)
	now := time.Now().UTC()
	previous := record.Intent.Previous
	previous.Storage.ObservedAt = now.Add(-2 * time.Second)
	current := previous
	current.Storage.ObservedAt = now.Add(-time.Second)
	current.Storage.ClusterTime.Increment++
	if current == previous || !sameFreshMaintenanceConfiguration(previous, current, now) {
		t.Fatal("fresh reread of same document refused")
	}
	for _, mutate := range []func(*hostmongo.PBMPITRMaintenanceState){
		func(s *hostmongo.PBMPITRMaintenanceState) { s.Enabled = !s.Enabled },
		func(s *hostmongo.PBMPITRMaintenanceState) { s.Storage.ConfigID = "foreign" },
		func(s *hostmongo.PBMPITRMaintenanceState) { s.Storage.DocumentSHA256 = "foreign" },
		func(s *hostmongo.PBMPITRMaintenanceState) { s.Storage.ConfigurationSHA256 = "foreign" },
		func(s *hostmongo.PBMPITRMaintenanceState) { s.Storage.ManifestSHA256 = "foreign" },
		func(s *hostmongo.PBMPITRMaintenanceState) { s.Storage.Epoch.Increment++ },
		func(s *hostmongo.PBMPITRMaintenanceState) { s.Storage.ClusterTime.Seconds-- },
		func(s *hostmongo.PBMPITRMaintenanceState) {
			s.Storage.ObservedAt = previous.Storage.ObservedAt.Add(-time.Nanosecond)
		},
		func(s *hostmongo.PBMPITRMaintenanceState) { s.Storage.ObservedAt = now.Add(time.Nanosecond) },
	} {
		bad := current
		mutate(&bad)
		if sameFreshMaintenanceConfiguration(previous, bad, now) {
			t.Fatal("drift or time reversal accepted")
		}
	}
	if sameFreshMaintenanceConfiguration(previous, current, now.Add(time.Minute)) {
		t.Fatal("stale comparison accepted")
	}
	var absent *maintenancePauseAuthority
	if absent.BeforePBMPITRMaintenance(context.Background(), record.Intent) == nil {
		t.Fatal("nil authority accepted")
	}
}

func pauseJournalFixture(t *testing.T, action ...string) (*maintenanceSession, *os.Root, *os.Root, maintenancePauseIntentRecord, maintenancePauseOutcomeRecord) {
	t.Helper()
	review := maintenanceWireFixture(t)
	if len(action) == 1 {
		review.Action = action[0]
	} else if len(action) != 0 {
		t.Fatal("one maintenance action required")
	}
	issued := review.CreatedAt.Add(time.Second)
	wire := maintenanceRequestFixture(t, review, issued)
	request, err := ParseMaintenanceRequest(marshalMaintenance(t, wire), issued)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := bootFilesFixture(t)
	if err := root.Mkdir(maintenanceDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := openMaintenanceDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	base := MaintenanceIntent{"HostMaintenanceIntentV1", review.OperationID, review.Action, request.SHA256(), strings.Repeat("b", 64), wire.LockGeneration, wire.LockGeneration, strings.Repeat("c", 64), issued}
	if err := writeStageRecord(dir, maintenanceIntentName, base); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(base)
	dirInfo, err := dir.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	fileInfo, err := dir.Lstat(maintenanceIntentName)
	if err != nil {
		t.Fatal(err)
	}
	s := &maintenanceSession{root: root, request: request, intent: base, intentBytes: raw, directoryInfo: dirInfo, intentInfo: fileInfo}
	storage := hostmongo.PBMStorageSnapshot{ConfigID: strings.Repeat("a", 24), DocumentSHA256: strings.Repeat("d", 64), ConfigurationSHA256: strings.Repeat("e", 64), ManifestSHA256: strings.Repeat("f", 64), Epoch: hostmongo.Timestamp{Seconds: 10}, ClusterTime: hostmongo.Timestamp{Seconds: 12}, ObservedAt: issued}
	change := hostmongo.PBMPITRMaintenanceIntent{Previous: hostmongo.PBMPITRMaintenanceState{Storage: storage, Enabled: true}, Enabled: false, Epoch: hostmongo.Timestamp{Seconds: 12}, DocumentSHA256: strings.Repeat("1", 64)}
	intent := maintenancePauseIntentRecord{"HostMaintenancePITRPauseIntentV1", review.OperationID, request.SHA256(), base.AuthorizationSHA256, storage.ConfigurationSHA256, change, issued.Add(time.Second)}
	paused := storage
	paused.DocumentSHA256 = change.DocumentSHA256
	paused.Epoch = change.Epoch
	paused.ObservedAt = issued.Add(2 * time.Second)
	outcome := maintenancePauseOutcomeRecord{"HostMaintenancePITRPauseOutcomeV1", review.OperationID, "", hostmongo.PBMPITRMaintenanceState{Storage: paused}, issued.Add(3 * time.Second)}
	return s, root, dir, intent, outcome
}

func TestMaintenancePITRPauseJournalPinsIncompleteAndCompletedEffects(t *testing.T) {
	for _, fault := range []string{"none", "intent-only", "removed", "same-bytes-replaced", "modified", "extra", "wrong-outcome", "directory-replaced"} {
		t.Run(fault, func(t *testing.T) {
			s, root, dir, intent, outcome := pauseJournalFixture(t)
			if s.checkJournal() != nil {
				t.Fatal("initial maintenance fence invalid")
			}
			intentFile, err := s.writeMaintenanceStageFile(maintenancePauseIntentName, intent)
			if err != nil {
				t.Fatal(err)
			}
			s.pauseFiles[0] = intentFile
			if s.checkJournal() != nil || noMaintenanceFence(root) {
				t.Fatal("durable pause intent not retained as a fence")
			}
			if fault == "intent-only" {
				return
			}
			outcome.IntentSHA256 = maintenanceDigest(intentFile.data)
			if fault == "wrong-outcome" {
				outcome.Paused.Storage.Epoch.Seconds++
			}
			outcomeFile, err := s.writeMaintenanceStageFile(maintenancePauseOutcomeName, outcome)
			if err != nil {
				t.Fatal(err)
			}
			s.pauseFiles[1] = outcomeFile
			if fault == "wrong-outcome" {
				if s.checkJournal() == nil {
					t.Fatal("unrelated paused state accepted")
				}
				return
			}
			if s.checkJournal() != nil {
				t.Fatal("exact pause outcome refused")
			}
			switch fault {
			case "removed":
				err = dir.Remove(maintenancePauseOutcomeName)
			case "same-bytes-replaced":
				err = dir.Rename(maintenancePauseOutcomeName, "saved")
				if err == nil {
					err = dir.WriteFile(maintenancePauseOutcomeName, outcomeFile.data, 0600)
				}
			case "modified":
				err = dir.WriteFile(maintenancePauseOutcomeName, []byte(`{}`), 0600)
			case "extra":
				err = dir.WriteFile("unknown.json", []byte(`{}`), 0600)
			case "directory-replaced":
				err = root.Rename(maintenanceDirectory, "maintenance.saved")
				if err == nil {
					err = root.Mkdir(maintenanceDirectory, 0700)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault == "none" {
				if s.checkJournal() != nil {
					t.Fatal("unchanged pause journal refused")
				}
			} else if s.checkJournal() == nil {
				t.Fatal("altered pause journal accepted")
			}
		})
	}
}

func TestMaintenancePITRPauseRejectsInvalidLineage(t *testing.T) {
	_, _, _, intent, outcome := pauseJournalFixture(t)
	outcome.Paused.Storage.DocumentSHA256 = intent.Intent.DocumentSHA256
	if !validPausedPITR(intent.Intent, outcome.Paused) {
		t.Fatal("valid conditional pause state refused")
	}
	for _, fault := range []string{"not paused", "other config", "old document", "other epoch", "other manifest", "older read", "older cluster clock"} {
		t.Run(fault, func(t *testing.T) {
			changed := outcome.Paused
			switch fault {
			case "not paused":
				changed.Enabled = true
			case "other config":
				changed.Storage.ConfigID = strings.Repeat("2", 24)
			case "old document":
				changed.Storage.DocumentSHA256 = intent.Intent.Previous.Storage.DocumentSHA256
			case "other epoch":
				changed.Storage.Epoch.Seconds++
			case "other manifest":
				changed.Storage.ManifestSHA256 = strings.Repeat("2", 64)
			case "older read":
				changed.Storage.ObservedAt = intent.Intent.Previous.Storage.ObservedAt.Add(-time.Second)
			case "older cluster clock":
				changed.Storage.ClusterTime.Seconds--
			}
			if validPausedPITR(intent.Intent, changed) {
				t.Fatal("invalid pause lineage accepted")
			}
		})
	}
}

func TestMaintenancePITRPauseAndRequestRefreshShareOneFence(t *testing.T) {
	for _, order := range []string{"refresh-before-pause", "refresh-after-pause"} {
		t.Run(order, func(t *testing.T) {
			s, root, _, intent, outcome := pauseJournalFixture(t)
			secondWire := s.request.request
			secondWire.IssuedAt = secondWire.IssuedAt.Add(20 * time.Second)
			secondWire.ValidUntil = secondWire.IssuedAt.Add(time.Minute)
			second, err := ParseMaintenanceRequest(marshalMaintenance(t, secondWire), secondWire.IssuedAt)
			if err != nil {
				t.Fatal(err)
			}
			refresh := func() {
				t.Helper()
				if s.recordRefresh(second, secondWire.IssuedAt.Add(time.Second)) != nil {
					t.Fatal("refresh was lost across a pause stage")
				}
				s.request = second
			}
			if order == "refresh-before-pause" {
				refresh()
				intent.RequestSHA256 = second.SHA256()
				intent.RecordedAt = secondWire.IssuedAt.Add(2 * time.Second)
				outcome.RecordedAt = secondWire.IssuedAt.Add(3 * time.Second)
			}
			first, err := s.writeMaintenanceStageFile(maintenancePauseIntentName, intent)
			if err != nil {
				t.Fatal(err)
			}
			s.pauseFiles[0] = first
			outcome.IntentSHA256 = maintenanceDigest(first.data)
			secondFile, err := s.writeMaintenanceStageFile(maintenancePauseOutcomeName, outcome)
			if err != nil {
				t.Fatal(err)
			}
			s.pauseFiles[1] = secondFile
			if s.checkJournal() != nil {
				t.Fatal("pause and refresh records refused")
			}
			if order == "refresh-after-pause" {
				refresh()
			}
			if s.checkJournal() != nil || noMaintenanceFence(root) {
				t.Fatal("refreshed request cleared the original fence")
			}
		})
	}
}
