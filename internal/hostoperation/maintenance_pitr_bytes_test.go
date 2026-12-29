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

func bytesJournalFixture(t *testing.T, action ...string) (*maintenanceSession, *os.Root, *os.Root, maintenanceBytesRecord) {
	t.Helper()
	s, root, dir, bridge := bridgeJournalFixture(t, action...)
	file, err := s.writeMaintenanceStageFile(maintenanceBridgeName, bridge)
	if err != nil {
		t.Fatal(err)
	}
	s.bridgeFile = file
	s.backupBucket, s.backupPrefix = maintenanceBackupTarget(automationRecordsDesired(t).JSON())
	if s.checkJournal() != nil {
		t.Fatal("bridge fixture invalid")
	}
	observed := bridge.RecordedAt.Add(time.Second)
	receipt := PITRByteVerification{"PITRByteVerificationV1", bridge.InputSHA256, s.backupBucket, strings.Repeat("a", 64), strings.Repeat("b", 64), s.backupPrefix + "/" + bridge.Input.Bridge.File, "123", "1", bridge.Input.Bridge.Size, bridge.Input.Bridge.Size, "AAAAAA==", strings.Repeat("c", 64), observed, observed, observed.Add(time.Minute)}
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	record := maintenanceBytesRecord{"HostMaintenancePITRBytesV1", s.intent.OperationID, s.request.SHA256(), maintenanceDigest(file.data), bridge.InputSHA256, receipt, maintenanceDigest(raw), observed.Add(time.Second)}
	return s, root, dir, record
}

func TestMaintenancePITRBytesPinControllerReceiptAndOriginalTarget(t *testing.T) {
	for _, fault := range []string{"none", "missing", "same-bytes-replaced", "modified", "extra", "directory-replaced", "wrong-bridge", "wrong-input", "wrong-receipt-hash", "wrong-bucket", "wrong-object", "wrong-generation", "wrong-size", "stale", "before-bridge", "missing-target"} {
		t.Run(fault, func(t *testing.T) {
			s, root, dir, record := bytesJournalFixture(t)
			switch fault {
			case "wrong-bridge":
				record.BridgeSHA256 = strings.Repeat("0", 64)
			case "wrong-input":
				record.InputSHA256 = strings.Repeat("0", 64)
			case "wrong-bucket":
				record.Receipt.Bucket = "foreign-bucket"
			case "wrong-object":
				record.Receipt.Object = "foreign/object"
			case "wrong-generation":
				record.Receipt.Generation = "0"
			case "wrong-size":
				record.Receipt.DecodedSize++
			case "stale":
				record.Receipt.ValidUntil = record.RecordedAt
			case "before-bridge":
				record.Receipt.ObservedAt = record.RecordedAt.Add(-time.Minute)
			case "missing-target":
				s.backupBucket = ""
			}
			raw, err := json.Marshal(record.Receipt)
			if err != nil {
				t.Fatal(err)
			}
			record.ReceiptSHA256 = maintenanceDigest(raw)
			if fault == "wrong-receipt-hash" {
				record.ReceiptSHA256 = strings.Repeat("0", 64)
			}
			file, err := s.writeMaintenanceStageFile(maintenanceBytesName, record)
			if err != nil {
				t.Fatal(err)
			}
			s.bytesFile = file
			if fault == "wrong-bridge" || fault == "wrong-input" || fault == "wrong-receipt-hash" || fault == "wrong-bucket" || fault == "wrong-object" || fault == "wrong-generation" || fault == "wrong-size" || fault == "stale" || fault == "before-bridge" || fault == "missing-target" {
				if s.checkJournal() == nil {
					t.Fatal("invalid byte verification accepted")
				}
				return
			}
			if s.checkJournal() != nil || noMaintenanceFence(root) {
				t.Fatal("valid byte receipt refused or maintenance fence cleared")
			}
			switch fault {
			case "missing":
				err = dir.Remove(maintenanceBytesName)
			case "same-bytes-replaced":
				err = dir.Rename(maintenanceBytesName, "saved")
				if err == nil {
					err = dir.WriteFile(maintenanceBytesName, file.data, 0600)
				}
			case "modified":
				err = dir.WriteFile(maintenanceBytesName, []byte(`{}`), 0600)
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
					t.Fatal("unchanged byte receipt refused")
				}
			} else if s.checkJournal() == nil {
				t.Fatal("changed byte receipt accepted")
			}
		})
	}
}

func TestMaintenancePITRBytesCannotRecordWithoutBridge(t *testing.T) {
	s, root, dir, _ := bridgeJournalFixture(t)
	s.database = &enrolledDatabase{desired: automationRecordsDesired(t)}
	if s.recordPITRBytes(context.Background(), PITRVerificationInput{}, PITRByteVerification{}) == nil || !s.failed || s.bytesFile != nil {
		t.Fatal("missing bridge admitted controller receipt")
	}
	if _, err := dir.Lstat(maintenanceBytesName); !os.IsNotExist(err) || noMaintenanceFence(root) {
		t.Fatal("failed receipt wrote a record or cleared the fence")
	}
}

func TestMaintenancePITRBytesRemainBoundAcrossApprovedRefresh(t *testing.T) {
	s, root, _, record := bytesJournalFixture(t)
	file, err := s.writeMaintenanceStageFile(maintenanceBytesName, record)
	if err != nil {
		t.Fatal(err)
	}
	s.bytesFile = file
	if s.checkJournal() != nil {
		t.Fatal("byte receipt fixture")
	}
	secondWire := s.request.request
	secondWire.IssuedAt = secondWire.IssuedAt.Add(20 * time.Second)
	secondWire.ValidUntil = secondWire.IssuedAt.Add(time.Minute)
	second, err := ParseMaintenanceRequest(marshalMaintenance(t, secondWire), secondWire.IssuedAt)
	if err != nil || s.recordRefresh(second, secondWire.IssuedAt.Add(time.Second)) != nil {
		t.Fatal("refresh detached original byte receipt", err)
	}
	s.request = second
	if s.checkJournal() != nil || noMaintenanceFence(root) {
		t.Fatal("refresh cleared byte receipt or maintenance fence")
	}
}
