// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func bridgeJournalFixture(t *testing.T, action ...string) (*maintenanceSession, *os.Root, *os.Root, maintenanceBridgeRecord) {
	t.Helper()
	s, root, dir, drain := drainJournalFixture(t, action...)
	stamp := uint32(drain.RecordedAt.Unix())
	drain.Completed.FirstWrite = hostmongo.Timestamp{Seconds: stamp - 5}
	drain.Completed.LastWrite = hostmongo.Timestamp{Seconds: stamp - 4}
	drain.Observation.Window.Backup.FirstWrite = drain.Completed.FirstWrite
	drain.Observation.Window.Backup.LastWrite = drain.Completed.LastWrite
	drain.Observation.Window.End = hostmongo.Timestamp{Seconds: stamp - 1}
	drain.Observation.Window.ClusterTime = hostmongo.Timestamp{Seconds: stamp}
	s.backup = drain.Completed
	file, err := s.writeMaintenanceStageFile(maintenanceDrainName, drain)
	if err != nil {
		t.Fatal(err)
	}
	s.drainFile = file
	if s.checkJournal() != nil {
		t.Fatal("drain fixture invalid")
	}
	window := drain.Observation.Window
	window.ObservedAt = drain.RecordedAt.Add(2 * time.Second)
	window.Backup.ObservedAt = window.ObservedAt
	window.ClusterTime.Seconds = uint32(window.ObservedAt.Unix())
	start, end := hostmongo.Timestamp{Seconds: stamp - 5}, hostmongo.Timestamp{Seconds: stamp - 3}
	first, last := time.Unix(int64(start.Seconds), 0).UTC(), time.Unix(int64(end.Seconds), 0).UTC()
	path := fmt.Sprintf("pbmPitr/rs0/%s/%s-%d.%s-%d.oplog.s2", first.Format("20060102"), first.Format("20060102150405"), start.Increment, last.Format("20060102150405"), end.Increment)
	bridgeBackup := s.backup
	bridgeBackup.ObservedAt = drain.RecordedAt.Add(3 * time.Second)
	bridge := hostmongo.PITRBridge{Backup: bridgeBackup, Found: true, MetadataID: strings.Repeat("a", 24), MetadataSHA256: strings.Repeat("d", 64), File: path, Start: start, End: end, Size: 5, ObservedAt: bridgeBackup.ObservedAt}
	input := PITRVerificationInput{s.backup, bridge, window}
	record := maintenanceBridgeRecord{"HostMaintenancePITRBridgeV1", s.intent.OperationID, s.request.SHA256(), maintenanceDigest(file.data), input, input.SHA256(), drain.RecordedAt.Add(4 * time.Second)}
	return s, root, dir, record
}

func TestMaintenancePITRBridgePinsFreshOriginalAndPausedIndex(t *testing.T) {
	for _, fault := range []string{"none", "missing", "same-bytes-replaced", "changed", "extra", "wrong-drain", "wrong-original", "wrong-input-hash", "changed-index", "wrong-file", "older-window", "directory-replaced"} {
		t.Run(fault, func(t *testing.T) {
			s, root, dir, record := bridgeJournalFixture(t)
			switch fault {
			case "wrong-drain":
				record.DrainSHA256 = strings.Repeat("0", 64)
			case "wrong-original":
				record.Input.Completed.MetadataSHA256 = strings.Repeat("0", 64)
			case "changed-index":
				record.Input.Window.IndexSHA256 = strings.Repeat("0", 64)
			case "wrong-file":
				record.Input.Bridge.File = "foreign"
			case "older-window":
				record.Input.Window.ObservedAt = record.RecordedAt.Add(-time.Minute)
			}
			record.InputSHA256 = record.Input.SHA256()
			if fault == "wrong-input-hash" {
				record.InputSHA256 = strings.Repeat("0", 64)
			}
			file, err := s.writeMaintenanceStageFile(maintenanceBridgeName, record)
			if err != nil {
				t.Fatal(err)
			}
			s.bridgeFile = file
			if fault == "wrong-drain" || fault == "wrong-original" || fault == "wrong-input-hash" || fault == "changed-index" || fault == "wrong-file" || fault == "older-window" {
				if s.checkJournal() == nil {
					t.Fatal("invalid bridge input accepted")
				}
				return
			}
			if s.checkJournal() != nil || noMaintenanceFence(root) {
				t.Fatal("valid bridge input refused or fence cleared")
			}
			switch fault {
			case "missing":
				err = dir.Remove(maintenanceBridgeName)
			case "same-bytes-replaced":
				err = dir.Rename(maintenanceBridgeName, "saved")
				if err == nil {
					err = dir.WriteFile(maintenanceBridgeName, file.data, 0600)
				}
			case "changed":
				err = dir.WriteFile(maintenanceBridgeName, []byte(`{}`), 0600)
			case "extra":
				err = dir.WriteFile("foreign.json", []byte(`{}`), 0600)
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
					t.Fatal("unchanged bridge refused")
				}
			} else if s.checkJournal() == nil {
				t.Fatal("altered bridge accepted")
			}
		})
	}
}

func TestMaintenancePITRBridgeMissingDatabaseCannotRead(t *testing.T) {
	s, root, dir, _ := bridgeJournalFixture(t)
	_, err := s.observePITRBridge(context.Background())
	if err == nil || !s.failed || s.bridgeFile != nil {
		t.Fatal("missing enrolled database admitted bridge")
	}
	if _, err := dir.Lstat(maintenanceBridgeName); !os.IsNotExist(err) || noMaintenanceFence(root) {
		t.Fatal("failed bridge wrote a record or cleared the fence")
	}
}

func TestMaintenancePITRBridgeRemainsBoundAcrossApprovedRefresh(t *testing.T) {
	s, root, _, record := bridgeJournalFixture(t)
	file, err := s.writeMaintenanceStageFile(maintenanceBridgeName, record)
	if err != nil {
		t.Fatal(err)
	}
	s.bridgeFile = file
	if s.checkJournal() != nil {
		t.Fatal("bridge fixture")
	}
	secondWire := s.request.request
	secondWire.IssuedAt = secondWire.IssuedAt.Add(20 * time.Second)
	secondWire.ValidUntil = secondWire.IssuedAt.Add(time.Minute)
	second, err := ParseMaintenanceRequest(marshalMaintenance(t, secondWire), secondWire.IssuedAt)
	if err != nil || s.recordRefresh(second, secondWire.IssuedAt.Add(time.Second)) != nil {
		t.Fatal("refresh detached bridge input", err)
	}
	s.request = second
	if s.checkJournal() != nil || noMaintenanceFence(root) {
		t.Fatal("refresh cleared bridge fence")
	}
}
