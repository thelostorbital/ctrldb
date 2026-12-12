// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func drainJournalFixture(t *testing.T, action ...string) (*maintenanceSession, *os.Root, *os.Root, maintenanceDrainRecord) {
	t.Helper()
	s, root, dir, intent, outcome := pauseJournalFixture(t, action...)
	first, err := s.writeMaintenanceStageFile(maintenancePauseIntentName, intent)
	if err != nil {
		t.Fatal(err)
	}
	s.pauseFiles[0] = first
	outcome.IntentSHA256 = maintenanceDigest(first.data)
	second, err := s.writeMaintenanceStageFile(maintenancePauseOutcomeName, outcome)
	if err != nil {
		t.Fatal(err)
	}
	s.pauseFiles[1] = second
	if s.checkJournal() != nil {
		t.Fatal("paused state fixture")
	}
	backup := hostmongo.BackupIdentity{Name: "2026-09-24T01:00:00Z", OperationID: "1234567890abcdef12345678"}
	windowAt := outcome.RecordedAt.Add(2 * time.Second)
	snapshot := hostmongo.BackupSnapshot{MetadataID: strings.Repeat("a", 24), Name: backup.Name, OperationID: backup.OperationID, MetadataSHA256: strings.Repeat("b", 64), ConfigurationSHA256: intent.StorageSHA256, Size: 10,
		FirstWrite: hostmongo.Timestamp{Seconds: 11}, LastWrite: hostmongo.Timestamp{Seconds: 12}, StartedAt: intent.RecordedAt, CompletedAt: outcome.RecordedAt, ObservedAt: windowAt}
	completed := snapshot
	completed.ObservedAt = outcome.RecordedAt
	s.backup = completed
	window := hostmongo.PITRWindow{Backup: snapshot, ReplicaSet: "rs0", Chunks: 1, Bytes: 10, End: hostmongo.Timestamp{Seconds: 13}, IndexSHA256: strings.Repeat("c", 64), ClusterTime: hostmongo.Timestamp{Seconds: 14}, ObservedAt: windowAt}
	paused := outcome.Paused
	paused.Storage.ObservedAt = outcome.RecordedAt.Add(time.Second)
	paused.Storage.ClusterTime.Seconds++
	observed := hostmongo.PBMPITRDrainObservation{Paused: paused, Window: window, ObservedAt: outcome.RecordedAt.Add(3 * time.Second)}
	record := maintenanceDrainRecord{"HostMaintenancePITRDrainV1", s.intent.OperationID, s.request.SHA256(), maintenanceDigest(second.data), backup, completed, observed, outcome.RecordedAt.Add(4 * time.Second)}
	return s, root, dir, record
}

func TestMaintenancePITRDrainJournalPinsOneObservation(t *testing.T) {
	for _, fault := range []string{"none", "missing", "same-bytes-replaced", "modified", "extra", "wrong-pause", "wrong-backup", "wrong-original", "wrong-epoch", "stale-window", "bad-clock", "directory-replaced"} {
		t.Run(fault, func(t *testing.T) {
			s, root, dir, record := drainJournalFixture(t)
			switch fault {
			case "wrong-pause":
				record.PauseOutcomeSHA256 = strings.Repeat("0", 64)
			case "wrong-backup":
				record.Backup.Name = "foreign"
			case "wrong-original":
				record.Completed.MetadataSHA256 = strings.Repeat("0", 64)
			case "wrong-epoch":
				record.Observation.Paused.Storage.Epoch.Seconds++
			case "stale-window":
				record.Observation.Window.ObservedAt = record.Observation.Window.Backup.CompletedAt.Add(-time.Second)
			case "bad-clock":
				record.RecordedAt = record.Observation.ObservedAt.Add(-time.Second)
			}
			file, err := s.writeMaintenanceStageFile(maintenanceDrainName, record)
			if err != nil {
				t.Fatal(err)
			}
			s.drainFile = file
			if fault == "wrong-pause" || fault == "wrong-backup" || fault == "wrong-original" || fault == "wrong-epoch" || fault == "stale-window" || fault == "bad-clock" {
				if s.checkJournal() == nil {
					t.Fatal("invalid drain lineage accepted")
				}
				return
			}
			if s.checkJournal() != nil || noMaintenanceFence(root) {
				t.Fatal("read-only drain record invalid or maintenance fence cleared")
			}
			switch fault {
			case "missing":
				err = dir.Remove(maintenanceDrainName)
			case "same-bytes-replaced":
				err = dir.Rename(maintenanceDrainName, "saved")
				if err == nil {
					err = dir.WriteFile(maintenanceDrainName, file.data, 0600)
				}
			case "modified":
				err = dir.WriteFile(maintenanceDrainName, []byte(`{}`), 0600)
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
					t.Fatal("unchanged drain refused")
				}
			} else if s.checkJournal() == nil {
				t.Fatal("altered drain retained")
			}
		})
	}
}

func TestMaintenancePITRDrainRemainsBoundAcrossApprovedRefresh(t *testing.T) {
	s, root, _, record := drainJournalFixture(t)
	file, err := s.writeMaintenanceStageFile(maintenanceDrainName, record)
	if err != nil {
		t.Fatal(err)
	}
	s.drainFile = file
	if s.checkJournal() != nil {
		t.Fatal("drain fixture")
	}
	secondWire := s.request.request
	secondWire.IssuedAt = secondWire.IssuedAt.Add(20 * time.Second)
	secondWire.ValidUntil = secondWire.IssuedAt.Add(time.Minute)
	second, err := ParseMaintenanceRequest(marshalMaintenance(t, secondWire), secondWire.IssuedAt)
	if err != nil || s.recordRefresh(second, secondWire.IssuedAt.Add(time.Second)) != nil {
		t.Fatal("refresh detached drain observation", err)
	}
	s.request = second
	if s.checkJournal() != nil || noMaintenanceFence(root) {
		t.Fatal("refresh cleared drained maintenance fence")
	}
}

func TestMaintenancePITRDrainMissingEnrolledDatabaseCannotRead(t *testing.T) {
	s, root, dir, _ := drainJournalFixture(t)
	_, err := s.observePITRDrain(context.Background())
	if err == nil || !s.failed || s.drainFile != nil {
		t.Fatal("missing live database admitted drain")
	}
	if _, err := dir.Lstat(maintenanceDrainName); !os.IsNotExist(err) || noMaintenanceFence(root) {
		t.Fatal("failed drain wrote a record or cleared the fence")
	}
}
