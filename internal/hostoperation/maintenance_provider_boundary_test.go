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

func providerBoundaryJournalFixture(t *testing.T, action ...string) (*maintenanceSession, *os.Root, *os.Root, maintenanceProviderBoundaryRecord) {
	t.Helper()
	s, root, dir, route := routeBytesJournalFixture(t, action...)
	file, err := s.writeMaintenanceStageFile(maintenanceRouteBytesName, route)
	if err != nil {
		t.Fatal(err)
	}
	s.routeBytesFile = file
	if s.checkJournal() != nil {
		t.Fatal("route byte fixture invalid")
	}
	observed := route.RecordedAt.Add(time.Second)
	boundary := vmmaintenance.ProviderBoundary{Schema: "OriginalVMMaintenanceProviderBoundaryV1", HistorySHA256: maintenanceDigest(s.request.request.Review),
		ApprovalSHA256: s.request.request.ApprovalSHA256, RecoverySHA256: s.request.review.RecoverySHA256, RecoveryRouteSHA256: strings.Repeat("a", 64),
		RecoveryProtectionSHA256: strings.Repeat("b", 64), ComputeSHA256: strings.Repeat("c", 64), CostComparisonSHA256: strings.Repeat("d", 64),
		ObservedAt: observed, CompletedAt: observed.Add(time.Second), ValidUntil: route.Route.ValidUntil}
	raw, err := json.Marshal(boundary)
	if err != nil {
		t.Fatal(err)
	}
	record := maintenanceProviderBoundaryRecord{"HostMaintenanceProviderBoundaryV1", s.intent.OperationID, s.request.SHA256(), maintenanceDigest(file.data),
		boundary, maintenanceDigest(raw), boundary.CompletedAt.Add(time.Second), boundary.ValidUntil}
	return s, root, dir, record
}

func TestMaintenanceProviderBoundaryJournalBindsApprovedRecoveryAndFreshRoute(t *testing.T) {
	for _, fault := range []string{"none", "wrong approval", "wrong history", "wrong rehearsal", "wrong route record", "wrong digest", "old observation", "expired route", "extended window", "missing file", "replaced file", "extra file"} {
		t.Run(fault, func(t *testing.T) {
			s, root, dir, record := providerBoundaryJournalFixture(t)
			switch fault {
			case "wrong approval":
				record.Boundary.ApprovalSHA256 = strings.Repeat("0", 64)
			case "wrong history":
				record.Boundary.HistorySHA256 = strings.Repeat("0", 64)
			case "wrong rehearsal":
				record.Boundary.RecoverySHA256 = strings.Repeat("0", 64)
			case "wrong route record":
				record.RouteBytesSHA256 = strings.Repeat("0", 64)
			case "old observation":
				record.Boundary.ObservedAt = record.Boundary.ObservedAt.Add(-time.Minute)
			case "expired route":
				record.RecordedAt = record.ValidUntil
			case "extended window":
				record.ValidUntil = record.ValidUntil.Add(time.Second)
			}
			raw, err := json.Marshal(record.Boundary)
			if err != nil {
				t.Fatal(err)
			}
			record.BoundarySHA256 = maintenanceDigest(raw)
			if fault == "wrong digest" {
				record.BoundarySHA256 = strings.Repeat("0", 64)
			}
			file, err := s.writeMaintenanceStageFile(maintenanceProviderBoundaryName, record)
			if err != nil {
				t.Fatal(err)
			}
			s.providerBoundaryFile = file
			if fault != "none" && fault != "missing file" && fault != "replaced file" && fault != "extra file" {
				if s.checkJournal() == nil || noMaintenanceFence(root) {
					t.Fatal("invalid boundary admitted or fence removed")
				}
				return
			}
			if s.checkJournal() != nil || noMaintenanceFence(root) {
				t.Fatal("valid boundary refused or fence removed")
			}
			switch fault {
			case "missing file":
				err = dir.Remove(maintenanceProviderBoundaryName)
			case "replaced file":
				err = dir.Rename(maintenanceProviderBoundaryName, "saved")
				if err == nil {
					err = dir.WriteFile(maintenanceProviderBoundaryName, file.data, 0600)
				}
			case "extra file":
				err = dir.WriteFile("foreign.json", []byte(`{}`), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault != "none" && s.checkJournal() == nil {
				t.Fatal("changed boundary journal retained")
			}
		})
	}
}

func TestMaintenanceProviderBoundaryCannotRecordWithoutLiveHost(t *testing.T) {
	s, root, dir, record := providerBoundaryJournalFixture(t)
	if s.recordProviderBoundary(context.Background(), record.Boundary) == nil || !s.failed || s.providerBoundaryFile != nil {
		t.Fatal("missing enrolled database admitted provider evidence")
	}
	if _, err := dir.Lstat(maintenanceProviderBoundaryName); !os.IsNotExist(err) || noMaintenanceFence(root) {
		t.Fatal("failed boundary changed the fence")
	}
}
