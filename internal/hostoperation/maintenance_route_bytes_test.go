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

	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

func routeBytesJournalFixture(t *testing.T, action ...string) (*maintenanceSession, *os.Root, *os.Root, maintenanceRouteBytesRecord) {
	t.Helper()
	s, root, dir, pitr := bytesJournalFixture(t, action...)
	file, err := s.writeMaintenanceStageFile(maintenanceBytesName, pitr)
	if err != nil {
		t.Fatal(err)
	}
	s.bytesFile = file
	if s.checkJournal() != nil {
		t.Fatal("PITR byte fixture invalid")
	}
	observed := pitr.RecordedAt.Add(time.Second)
	proof := vmmaintenance.RouteBytes{Schema: "OriginalVMMaintenanceRouteBytesV1", HistorySHA256: maintenanceDigest(s.request.request.Review),
		InputSHA256: pitr.InputSHA256, ByteReceiptSHA256: pitr.ReceiptSHA256, HomeRouteSHA256: strings.Repeat("d", 64),
		SelectedPairsSHA256: strings.Repeat("e", 64), VerifiedPairsSHA256: strings.Repeat("f", 64), Objects: 4,
		DownloadedBytes: 64, ObservedAt: observed, CompletedAt: observed.Add(time.Second), ValidUntil: pitr.Receipt.ValidUntil}
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	record := maintenanceRouteBytesRecord{"HostMaintenanceRouteBytesV1", s.intent.OperationID, s.request.SHA256(),
		maintenanceDigest(file.data), proof, maintenanceDigest(raw), proof.CompletedAt.Add(time.Second)}
	return s, root, dir, record
}

func TestMaintenanceRouteBytesJournalPinsEveryRecoveryInput(t *testing.T) {
	for _, fault := range []string{"none", "missing", "replacement", "extra", "wrong history", "wrong input", "wrong receipt", "wrong preceding record", "wrong route hash", "short route", "before PITR", "expired", "extends PITR"} {
		t.Run(fault, func(t *testing.T) {
			s, root, dir, record := routeBytesJournalFixture(t)
			switch fault {
			case "wrong history":
				record.Route.HistorySHA256 = strings.Repeat("0", 64)
			case "wrong input":
				record.Route.InputSHA256 = strings.Repeat("0", 64)
			case "wrong receipt":
				record.Route.ByteReceiptSHA256 = strings.Repeat("0", 64)
			case "wrong preceding record":
				record.PITRBytesSHA256 = strings.Repeat("0", 64)
			case "short route":
				record.Route.Objects = 3
			case "before PITR":
				record.Route.ObservedAt = record.Route.ObservedAt.Add(-time.Minute)
			case "extends PITR":
				record.Route.ValidUntil = record.Route.ValidUntil.Add(time.Second)
			case "expired":
				record.Route.ValidUntil = record.RecordedAt
			}
			raw, err := json.Marshal(record.Route)
			if err != nil {
				t.Fatal(err)
			}
			record.RouteSHA256 = maintenanceDigest(raw)
			if fault == "wrong route hash" {
				record.RouteSHA256 = strings.Repeat("0", 64)
			}
			file, err := s.writeMaintenanceStageFile(maintenanceRouteBytesName, record)
			if err != nil {
				t.Fatal(err)
			}
			s.routeBytesFile = file
			if fault == "wrong history" || fault == "wrong input" || fault == "wrong receipt" || fault == "wrong preceding record" ||
				fault == "wrong route hash" || fault == "short route" || fault == "before PITR" || fault == "expired" || fault == "extends PITR" {
				if s.checkJournal() == nil {
					t.Fatal("invalid route byte lineage accepted")
				}
				return
			}
			if s.checkJournal() != nil || noMaintenanceFence(root) {
				t.Fatal("valid route result refused or maintenance fence cleared")
			}
			switch fault {
			case "missing":
				err = dir.Remove(maintenanceRouteBytesName)
			case "replacement":
				err = dir.Rename(maintenanceRouteBytesName, "saved")
				if err == nil {
					err = dir.WriteFile(maintenanceRouteBytesName, file.data, 0600)
				}
			case "extra":
				err = dir.WriteFile("foreign.json", []byte(`{}`), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault == "none" {
				if s.checkJournal() != nil {
					t.Fatal("unchanged route result refused")
				}
			} else if s.checkJournal() == nil {
				t.Fatal("changed route result retained")
			}
		})
	}
}

func TestMaintenanceRouteBytesCannotRecordWithoutLiveHost(t *testing.T) {
	s, root, dir, record := routeBytesJournalFixture(t)
	if s.recordRouteBytes(context.Background(), record.Route) == nil || !s.failed || s.routeBytesFile != nil {
		t.Fatal("missing enrolled database admitted a provider byte result")
	}
	if _, err := dir.Lstat(maintenanceRouteBytesName); !os.IsNotExist(err) || noMaintenanceFence(root) {
		t.Fatal("failed route result wrote a record or cleared the fence")
	}
}
