// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"
)

func TestMaintenanceRefreshRequiresUnbrokenApprovedAcquisition(t *testing.T) {
	review := maintenanceWireFixture(t)
	issued := review.CreatedAt.Add(time.Second)
	firstWire := maintenanceRequestFixture(t, review, issued)
	first, err := ParseMaintenanceRequest(marshalMaintenance(t, firstWire), issued)
	if err != nil {
		t.Fatal(err)
	}
	secondWire := firstWire
	secondWire.IssuedAt = issued.Add(20 * time.Second)
	secondWire.ValidUntil = issued.Add(80 * time.Second)
	second, err := ParseMaintenanceRequest(marshalMaintenance(t, secondWire), secondWire.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	now := secondWire.IssuedAt.Add(time.Second)
	if !validMaintenanceRefresh(first, second, now) || validMaintenanceRefresh(first, second, firstWire.ValidUntil) || validMaintenanceRefresh(ParsedMaintenanceRequest{}, second, now) {
		t.Fatal("continuous live refresh boundary")
	}
	renewedWire := secondWire
	renewedWire.LockGeneration = "1000"
	renewedWire.Lock = bytes.Clone(secondWire.Lock)
	oldHeartbeat := issued.Format(time.RFC3339Nano)
	newHeartbeat := issued.Add(15 * time.Second).Format(time.RFC3339Nano)
	oldLease := issued.Add(5 * time.Minute).Format(time.RFC3339Nano)
	newLease := issued.Add(5*time.Minute + 15*time.Second).Format(time.RFC3339Nano)
	renewedWire.Lock = bytes.Replace(renewedWire.Lock, []byte(`"heartbeatAt":"`+oldHeartbeat+`"`), []byte(`"heartbeatAt":"`+newHeartbeat+`"`), 1)
	renewedWire.Lock = bytes.Replace(renewedWire.Lock, []byte(`"leaseUntil":"`+oldLease+`"`), []byte(`"leaseUntil":"`+newLease+`"`), 1)
	renewedWire.Lock = bytes.Replace(renewedWire.Lock, []byte(`"heartbeatSequence":1`), []byte(`"heartbeatSequence":2`), 1)
	renewedWire.Lock = regexp.MustCompile(`"recordSha256":"[0-9a-f]{64}"`).ReplaceAll(renewedWire.Lock, []byte(`"recordSha256":""`))
	sum := sha256.Sum256(renewedWire.Lock)
	renewedWire.Lock = bytes.Replace(renewedWire.Lock, []byte(`"recordSha256":""`), []byte(fmt.Sprintf(`"recordSha256":"%x"`, sum)), 1)
	renewed, err := ParseMaintenanceRequest(marshalMaintenance(t, renewedWire), renewedWire.IssuedAt)
	if err != nil || renewed.prior.SHA256() == first.prior.SHA256() || !validMaintenanceRefresh(first, renewed, now) {
		t.Fatal("renewed heartbeat in same acquisition refused", err)
	}
	ack := MaintenanceRefreshRecord{"HostMaintenanceRefreshV1", review.OperationID, firstWire.ApprovalSHA256, firstWire.AcquisitionSHA256, first.SHA256(), renewed.SHA256(), first.prior.SHA256(), renewed.prior.SHA256(), firstWire.LockGeneration, renewedWire.LockGeneration, now}
	if !ack.Matches(first, renewed, secondWire.IssuedAt, now) {
		t.Fatal("receipt for renewed lock generation refused")
	}
	for _, fault := range []string{"same request", "same issuance", "no extension", "rewritten same bytes", "changed bytes same generation", "changed approval", "changed review", "changed acquisition", "expired old", "expired next"} {
		t.Run(fault, func(t *testing.T) {
			candidate := second
			at := now
			switch fault {
			case "same request":
				candidate = first
			case "same issuance":
				candidate.request.IssuedAt = first.request.IssuedAt
			case "no extension":
				candidate.request.ValidUntil = first.request.ValidUntil
			case "rewritten same bytes":
				candidate.request.LockGeneration = "1000"
			case "changed bytes same generation":
				candidate = renewed
				candidate.request.LockGeneration = first.request.LockGeneration
			case "changed approval":
				candidate.request.ApprovalSHA256 = "foreign"
			case "changed review":
				candidate.request.Review = []byte(`{}`)
			case "changed acquisition":
				candidate.request.AcquisitionSHA256 = "foreign"
			case "expired old":
				at = first.request.ValidUntil
			case "expired next":
				at = second.request.ValidUntil
			}
			if validMaintenanceRefresh(first, candidate, at) {
				t.Fatal("invalid refresh advanced session")
			}
		})
	}
}

func TestMaintenanceRefreshJournalPinsExactSequence(t *testing.T) {
	for _, fault := range []string{"none", "renewed before fence", "missing", "same bytes replacement", "changed bytes", "extra", "directory replacement"} {
		t.Run(fault, func(t *testing.T) {
			review := maintenanceWireFixture(t)
			issued := review.CreatedAt.Add(time.Second)
			firstWire := maintenanceRequestFixture(t, review, issued)
			first, err := ParseMaintenanceRequest(marshalMaintenance(t, firstWire), issued)
			if err != nil {
				t.Fatal(err)
			}
			secondWire := firstWire
			secondWire.IssuedAt = issued.Add(20 * time.Second)
			secondWire.ValidUntil = issued.Add(80 * time.Second)
			second, err := ParseMaintenanceRequest(marshalMaintenance(t, secondWire), secondWire.IssuedAt)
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
			defer func() {
				if err := dir.Close(); err != nil {
					t.Error(err)
				}
			}()
			intent := MaintenanceIntent{Schema: "HostMaintenanceIntentV1", OperationID: review.OperationID, Action: review.Action, RequestSHA256: first.SHA256(), AuthorizationSHA256: review.ApplyApprovalSHA256, LockGeneration: firstWire.LockGeneration, RequestLockGeneration: firstWire.LockGeneration, AutomationRecordsSHA256: review.ServiceEvidenceSHA256, CreatedAt: issued}
			if fault == "renewed before fence" {
				// A fresh host read can see a later heartbeat than the signed
				// request. Refresh still chains from the signed generation.
				intent.LockGeneration = "1000"
			}
			if err := writeStageRecord(dir, maintenanceIntentName, intent); err != nil {
				t.Fatal(err)
			}
			intentRaw, _ := json.Marshal(intent)
			dirInfo, err := dir.Stat(".")
			if err != nil {
				t.Fatal(err)
			}
			intentInfo, err := dir.Lstat(maintenanceIntentName)
			if err != nil {
				t.Fatal(err)
			}
			s := &maintenanceSession{root: root, request: first, intent: intent, directoryInfo: dirInfo, intentInfo: intentInfo, intentBytes: intentRaw}
			if s.checkJournal() != nil || s.recordRefresh(second, secondWire.IssuedAt.Add(time.Second)) != nil || len(s.refreshFiles) != 1 {
				t.Fatal("valid refresh not durably recorded")
			}
			var record MaintenanceRefreshRecord
			name := maintenanceRefreshName(1)
			raw, err := dir.ReadFile(name)
			if err != nil || json.Unmarshal(raw, &record) != nil || record.Schema != "HostMaintenanceRefreshV1" || record.OperationID != review.OperationID || record.PreviousRequestSHA256 != first.SHA256() || record.RequestSHA256 != second.SHA256() || record.PreviousLockSHA256 != first.prior.SHA256() || record.LockSHA256 != second.prior.SHA256() || record.AcquisitionSHA256 != first.request.AcquisitionSHA256 {
				t.Fatal("refresh lineage not recorded", err)
			}
			s.request = second
			if s.checkJournal() != nil || noMaintenanceFence(root) {
				t.Fatal("refresh lost original fence")
			}
			thirdWire := secondWire
			thirdWire.IssuedAt = issued.Add(40 * time.Second)
			thirdWire.ValidUntil = issued.Add(100 * time.Second)
			third, err := ParseMaintenanceRequest(marshalMaintenance(t, thirdWire), thirdWire.IssuedAt)
			if err != nil || s.recordRefresh(third, thirdWire.IssuedAt.Add(time.Second)) != nil {
				t.Fatal("second continuous refresh refused", err)
			}
			s.request = third
			if len(s.refreshFiles) != 2 || s.checkJournal() != nil {
				t.Fatal("refresh chain missing")
			}
			switch fault {
			case "missing":
				err = dir.Remove(name)
			case "same bytes replacement":
				err = dir.Rename(name, "saved")
				if err == nil {
					err = dir.WriteFile(name, raw, 0600)
				}
			case "changed bytes":
				err = dir.WriteFile(name, []byte(`{}`), 0600)
			case "extra":
				err = dir.WriteFile("refresh-000003.json", []byte(`{}`), 0600)
			case "directory replacement":
				err = root.Rename(maintenanceDirectory, "maintenance.saved")
				if err == nil {
					err = root.Mkdir(maintenanceDirectory, 0700)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault == "none" || fault == "renewed before fence" {
				if s.checkJournal() != nil {
					t.Fatal("unchanged refresh refused")
				}
			} else if s.checkJournal() == nil {
				t.Fatal("altered refresh journal retained")
			}
			if fault == "missing" {
				if _, err := dir.Lstat(name); !os.IsNotExist(err) {
					t.Fatal("removed refresh reappeared")
				}
			}
		})
	}
}
