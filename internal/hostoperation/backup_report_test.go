// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"strings"
	"testing"
	"time"
)

func backupReportFixture(t *testing.T) (host.PBMStorageConfiguration, string, hostmongo.BackupDispatchReceipt, time.Time) {
	t.Helper()
	input, _, _, _ := protectionInputFixture(t)
	desired, err := host.RenderProvisionedPBMStorage(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Second)
	return desired, strings.Repeat("a", 64), testBackupReceipt(PBMBackupPermit{Request: PBMStorageProtectionRequest{ConfigurationSHA256: desired.SHA256()}, ObservedAt: now}), time.Now().UTC()
}
func backupProgressReport(claim string, r hostmongo.BackupDispatchReceipt, seq uint64, status string, at time.Time) BackupObservation {
	p := hostmongo.BackupProgress{Backup: r.Intent.Backup, MetadataID: strings.Repeat("1", 24), Status: status, Heartbeat: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, ObservedAt: at}
	if status == "not-observed" {
		p.MetadataID = ""
		p.Heartbeat = hostmongo.Timestamp{}
	}
	return BackupObservation{Schema: "HostControllerBackupObservationV1", ClaimSHA256: claim, Sequence: seq, Progress: &p}
}
func backupCompleteReport(claim string, r hostmongo.BackupDispatchReceipt, seq uint64, at time.Time) BackupObservation {
	c := hostmongo.BackupSnapshot{MetadataID: strings.Repeat("1", 24), Name: r.Intent.Backup.Name, OperationID: r.Intent.Backup.OperationID, MetadataSHA256: strings.Repeat("b", 64), ConfigurationSHA256: r.Intent.ConfigurationSHA256, FirstWrite: hostmongo.Timestamp{Seconds: uint32(r.Intent.Timestamp), Increment: 1}, LastWrite: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, Size: 1024, StartedAt: time.Unix(r.Intent.Timestamp, 0).UTC(), CompletedAt: at.Truncate(time.Second), ObservedAt: at}
	return BackupObservation{Schema: "HostControllerBackupObservationV1", ClaimSHA256: claim, Sequence: seq, Completion: &c}
}
func TestBackupReportRejectsReorderingAndFalseCompletion(t *testing.T) {
	desired, claim, r, now := backupReportFixture(t)
	deadline := now.Add(time.Minute)
	for _, fault := range []string{"valid", "claim", "sequence", "future", "old", "wrong backup", "unknown", "extra", "complete before done"} {
		t.Run(fault, func(t *testing.T) {
			report := backupProgressReport(claim, r, 1, "running", now)
			switch fault {
			case "claim":
				report.ClaimSHA256 = strings.Repeat("f", 64)
			case "sequence":
				report.Sequence = 2
			case "future":
				report.Progress.ObservedAt = now.Add(time.Second)
			case "old":
				report.Progress.ObservedAt = now.Add(-31 * time.Second)
			case "wrong backup":
				report.Progress.Backup.Name = "foreign"
			case "unknown":
				report.Progress.Status = "unknown"
			case "complete before done":
				report = backupCompleteReport(claim, r, 1, now)
			}
			raw, _ := json.Marshal(report)
			if fault == "extra" {
				raw = append([]byte(`{"extra":true,`), raw[1:]...)
			}
			next, err := (BackupObservationState{}).Next(raw, claim, r, desired, deadline, now)
			if (err == nil) != (fault == "valid") {
				t.Fatal("report decision", fault, err)
			}
			if fault == "valid" && (next.Complete() || next.Failed() || next.Sequence() != 1) {
				t.Fatal("progress claimed terminal success")
			}
		})
	}
	for _, fault := range []string{"valid", "metadata replaced", "regressed", "missing after seen", "repeated time", "duplicate", "failed", "bad completion", "after completion"} {
		t.Run(fault, func(t *testing.T) {
			first := backupProgressReport(claim, r, 1, "running", now)
			raw, _ := json.Marshal(first)
			state, err := (BackupObservationState{}).Next(raw, claim, r, desired, deadline, now)
			if err != nil {
				t.Fatal(err)
			}
			at := now.Add(time.Second)
			report := backupProgressReport(claim, r, 2, "done", at)
			switch fault {
			case "metadata replaced":
				report.Progress.MetadataID = strings.Repeat("2", 24)
			case "regressed":
				report.Progress.Status = "starting"
			case "missing after seen":
				report = backupProgressReport(claim, r, 2, "not-observed", at)
			case "repeated time":
				report.Progress.ObservedAt = now
			case "duplicate":
				report.Sequence = 1
			case "failed":
				report.Progress.Status = "error"
			}
			raw, _ = json.Marshal(report)
			next, err := state.Next(raw, claim, r, desired, deadline, at)
			valid := fault == "valid" || fault == "failed" || fault == "bad completion" || fault == "after completion"
			if (err == nil) != valid {
				t.Fatal("transition decision", fault, err)
			}
			if !valid {
				return
			}
			if fault == "failed" {
				if !next.Failed() {
					t.Fatal("failure lost")
				}
				if _, err = next.Next(raw, claim, r, desired, deadline, at); err == nil {
					t.Fatal("failed state resumed")
				}
				return
			}
			at = at.Add(time.Second)
			completed := backupCompleteReport(claim, r, 3, at)
			if fault == "bad completion" {
				completed.Completion.OperationID = strings.Repeat("f", 24)
			}
			raw, _ = json.Marshal(completed)
			final, err := next.Next(raw, claim, r, desired, deadline, at)
			if fault == "bad completion" {
				if err == nil {
					t.Fatal("foreign completion accepted")
				}
				return
			}
			if err != nil || !final.Complete() {
				t.Fatal("completion rejected", err)
			}
			if _, err = final.Next(raw, claim, r, desired, deadline, at); err == nil {
				t.Fatal("completion replay accepted")
			}
		})
	}
}

type backupMonitorFixture struct {
	claim              string
	receipt            hostmongo.BackupDispatchReceipt
	fault              string
	reads, completions int
}

func (f *backupMonitorFixture) ObserveBackupProgress(ctx context.Context, _ host.PBMStorageConfiguration, b hostmongo.BackupIdentity) (hostmongo.BackupProgress, error) {
	f.reads++
	if ctx.Err() != nil || b != f.receipt.Intent.Backup || f.fault == "read" {
		return hostmongo.BackupProgress{}, errInitialization
	}
	status := "not-observed"
	if f.reads == 2 {
		status = "running"
	}
	if f.reads >= 3 {
		status = "done"
	}
	if f.fault == "failed" {
		status = "error"
	}
	p := *backupProgressReport(f.claim, f.receipt, uint64(f.reads), status, time.Now().UTC()).Progress
	if f.fault == "foreign" {
		p.Backup.Name = "foreign"
	}
	return p, nil
}
func (f *backupMonitorFixture) ObserveBackup(_ context.Context, _ host.PBMStorageConfiguration, b hostmongo.BackupIdentity) (hostmongo.BackupSnapshot, error) {
	f.completions++
	if b != f.receipt.Intent.Backup || f.fault == "completion" {
		return hostmongo.BackupSnapshot{}, errInitialization
	}
	return *backupCompleteReport(f.claim, f.receipt, 4, time.Now().UTC()).Completion, nil
}
func TestBackupMonitorStopsWithoutRetryOrRelease(t *testing.T) {
	for _, fault := range []string{"valid", "read", "foreign", "failed", "emit", "canceled", "completion", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			desired, claim, r, now := backupReportFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &backupMonitorFixture{claim: claim, receipt: r, fault: fault}
			var reports []BackupObservation
			deadline, interval := now.Add(time.Minute), time.Millisecond
			if fault == "deadline" {
				deadline = now.Add(100 * time.Millisecond)
				interval = time.Second
			}
			err := monitorHostBackup(ctx, f, desired, r, claim, deadline, interval, func(p BackupObservation) error {
				reports = append(reports, p)
				if fault == "emit" {
					return errControllerChannel
				}
				if fault == "canceled" {
					cancel()
				}
				return nil
			})
			if fault == "valid" {
				if err != nil || len(reports) != 4 || reports[3].Completion == nil || f.reads != 3 || f.completions != 1 {
					t.Fatal("monitor failed", err)
				}
				return
			}
			if err == nil {
				t.Fatal("failure continued")
			}
			switch fault {
			case "read", "foreign":
				if len(reports) != 0 || f.reads != 1 {
					t.Fatal("invalid observation emitted")
				}
			case "failed", "emit", "canceled":
				if len(reports) != 1 || f.reads != 1 || f.completions != 0 {
					t.Fatal("failure retried")
				}
			case "deadline":
				if f.reads > 1 || f.completions != 0 {
					t.Fatal("deadline allowed another observation")
				}
			case "completion":
				if len(reports) != 3 || f.completions != 1 {
					t.Fatal("completion error hidden")
				}
			}
		})
	}
}
