// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"fmt"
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
			next, err := (BackupObservationState{}).Next(raw, claim, r, desired, "rs0", deadline, now)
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
			state, err := (BackupObservationState{}).Next(raw, claim, r, desired, "rs0", deadline, now)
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
			next, err := state.Next(raw, claim, r, desired, "rs0", deadline, at)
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
				if _, err = next.Next(raw, claim, r, desired, "rs0", deadline, at); err == nil {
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
			final, err := next.Next(raw, claim, r, desired, "rs0", deadline, at)
			if fault == "bad completion" {
				if err == nil {
					t.Fatal("foreign completion accepted")
				}
				return
			}
			if err != nil || !final.Complete() {
				t.Fatal("completion rejected", err)
			}
			if _, err = final.Next(raw, claim, r, desired, "rs0", deadline, at); err == nil {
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
	bridges            int
	windows            int
	completed          hostmongo.BackupSnapshot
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
	f.completed = *backupCompleteReport(f.claim, f.receipt, 4, time.Now().UTC()).Completion
	return f.completed, nil
}
func TestBackupMonitorStopsWithoutRetryOrRelease(t *testing.T) {
	for _, fault := range []string{"valid", "read", "foreign", "failed", "emit", "canceled", "completion", "deadline", "bridge read", "bridge foreign", "bridge emit", "bridge cancel", "window read", "window foreign", "window emit", "window cancel"} {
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
			err := monitorHostBackup(ctx, f, desired, r, claim, "rs0", deadline, interval, func(p BackupObservation) error {
				reports = append(reports, p)
				if fault == "emit" || fault == "bridge emit" && p.PITR != nil || fault == "window emit" && p.Window != nil {
					return errControllerChannel
				}
				if fault == "canceled" || fault == "bridge cancel" && p.PITR != nil || fault == "window cancel" && p.Window != nil {
					cancel()
				}
				return nil
			})
			if fault == "valid" {
				if err != nil || len(reports) != 7 || reports[6].Window == nil || f.windows != 1 || reports[3].Completion == nil || reports[5].PITR == nil || !reports[5].PITR.Found || f.reads != 3 || f.completions != 1 || f.bridges != 2 {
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
			case "window read", "window foreign":
				if len(reports) != 6 || f.windows != 1 {
					t.Fatal("invalid window emitted or retried")
				}
			case "window emit", "window cancel":
				if len(reports) != 7 || f.windows != 1 {
					t.Fatal("window failure retried")
				}
			case "bridge read", "bridge foreign":
				if len(reports) != 4 || f.bridges != 1 {
					t.Fatal("invalid bridge emitted or retried")
				}
			case "bridge emit", "bridge cancel":
				if len(reports) != 5 || f.bridges != 1 {
					t.Fatal("bridge failure retried")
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

func backupBridgeReport(claim string, completed hostmongo.BackupSnapshot, seq uint64, found bool, at time.Time, replica string) BackupObservation {
	b := hostmongo.PITRBridge{Backup: completed, Found: found, ObservedAt: at}
	b.Backup.ObservedAt = at
	if found {
		b.MetadataID = strings.Repeat("2", 24)
		b.MetadataSHA256 = strings.Repeat("c", 64)
		b.Start = completed.LastWrite
		b.End = hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: completed.LastWrite.Increment + 1}
		b.Size = 128
		start, end := time.Unix(int64(b.Start.Seconds), 0).UTC(), time.Unix(int64(b.End.Seconds), 0).UTC()
		b.File = fmt.Sprintf("pbmPitr/%s/%s/%s-%d.%s-%d.oplog.s2", replica, start.Format("20060102"), start.Format("20060102150405"), b.Start.Increment, end.Format("20060102150405"), b.End.Increment)
	}
	return BackupObservation{Schema: "HostControllerBackupObservationV1", ClaimSHA256: claim, Sequence: seq, PITR: &b}
}
func (f *backupMonitorFixture) ObservePITRBridge(_ context.Context, _ host.PBMStorageConfiguration, _ hostmongo.BackupIdentity) (hostmongo.PITRBridge, error) {
	f.bridges++
	if f.fault == "bridge read" {
		return hostmongo.PITRBridge{}, errInitialization
	}
	b := *backupBridgeReport(f.claim, f.completed, uint64(4+f.bridges), f.bridges > 1, time.Now().UTC(), "rs0").PITR
	if f.fault == "bridge foreign" {
		b.Backup.OperationID = strings.Repeat("f", 24)
	}
	return b, nil
}
func TestBackupPITRReportsRequireOriginalCompletion(t *testing.T) {
	desired, claim, r, now := backupReportFixture(t)
	deadline := now.Add(time.Hour)
	done := backupProgressReport(claim, r, 1, "done", now)
	raw, _ := json.Marshal(done)
	state, err := (BackupObservationState{}).Next(raw, claim, r, desired, "rs0", deadline, now)
	if err != nil {
		t.Fatal(err)
	}
	complete := backupCompleteReport(claim, r, 2, now.Add(time.Second))
	for _, fault := range []string{"valid", "before completion", "foreign backup", "replica", "path", "gap", "missing with data", "duplicate fields", "full span", "expired wait", "replay after bridge"} {
		t.Run(fault, func(t *testing.T) {
			at := now.Add(2 * time.Second)
			next := state
			if fault != "before completion" {
				raw, _ = json.Marshal(complete)
				next, err = next.Next(raw, claim, r, desired, "rs0", deadline, at)
				if err != nil {
					t.Fatal(err)
				}
			}
			seq := uint64(3)
			if fault == "before completion" {
				seq = 2
			}
			switch fault {
			case "full span": // PBM uploads the first chunk one span after the backup.
				at = complete.Completion.ObservedAt.Add(desired.PITRSpan() + time.Minute)
			case "expired wait":
				at = complete.Completion.ObservedAt.Add(pitrChunkWait(desired))
			}
			report := backupBridgeReport(claim, *complete.Completion, seq, true, at, "rs0")
			switch fault {
			case "foreign backup":
				report.PITR.Backup.MetadataSHA256 = strings.Repeat("f", 64)
			case "replica":
				report = backupBridgeReport(claim, *complete.Completion, seq, true, at, "foreign")
			case "path":
				report.PITR.File = "../foreign"
			case "gap":
				report.PITR.Start.Increment++
			case "missing with data":
				report.PITR.Found = false
			}
			raw, _ = json.Marshal(report)
			if fault == "duplicate fields" {
				raw = append([]byte(`{"sequence":3,`), raw[1:]...)
			}
			final, err := next.Next(raw, claim, r, desired, "rs0", deadline, at)
			valid := fault == "valid" || fault == "full span" || fault == "replay after bridge"
			if (err == nil) != valid {
				t.Fatal("bridge decision", err)
			}
			if valid {
				if !final.Complete() || !final.BridgeObserved() {
					t.Fatal("missing metadata state")
				}
				if _, err = final.Next(raw, claim, r, desired, "rs0", deadline, at); err == nil {
					t.Fatal("bridge replay accepted")
				}
			}
		})
	}
}

func backupWindowReport(claim string, completed hostmongo.BackupSnapshot, seq uint64, at time.Time, replica string) BackupObservation {
	w := hostmongo.PITRWindow{Backup: completed, ReplicaSet: replica, Chunks: 1, Bytes: 128, End: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: completed.LastWrite.Increment + 1}, IndexSHA256: strings.Repeat("d", 64), ObservedAt: at}
	w.Backup.ObservedAt = at
	w.ClusterTime = w.End
	return BackupObservation{Schema: "HostControllerBackupObservationV1", ClaimSHA256: claim, Sequence: seq, Window: &w}
}
func (f *backupMonitorFixture) ObservePITRWindow(_ context.Context, _ host.PBMStorageConfiguration, _ hostmongo.BackupIdentity) (hostmongo.PITRWindow, error) {
	f.windows++
	if f.fault == "window read" {
		return hostmongo.PITRWindow{}, errInitialization
	}
	w := *backupWindowReport(f.claim, f.completed, 7, time.Now().UTC(), "rs0").Window
	if f.fault == "window foreign" {
		w.ReplicaSet = "foreign"
	}
	return w, nil
}
func TestBackupWindowReportsRequireRecordedBridge(t *testing.T) {
	desired, claim, receipt, now := backupReportFixture(t)
	deadline := now.Add(time.Hour)
	done := backupProgressReport(claim, receipt, 1, "done", now)
	complete := backupCompleteReport(claim, receipt, 2, now.Add(time.Second))
	bridge := backupBridgeReport(claim, *complete.Completion, 3, true, now.Add(2*time.Second), "rs0")
	for _, fault := range []string{"valid", "before bridge", "replica", "backup", "end regression", "size regression", "empty", "overflow", "digest", "future clock", "old clock", "stale", "mixed", "full span", "expired"} {
		t.Run(fault, func(t *testing.T) {
			state := BackupObservationState{}
			reports := []BackupObservation{done, complete, bridge}
			if fault == "before bridge" {
				reports = reports[:2]
			}
			for _, r := range reports {
				raw, _ := json.Marshal(r)
				var err error
				state, err = state.Next(raw, claim, receipt, desired, "rs0", deadline, now.Add(2*time.Second))
				if err != nil {
					t.Fatal(err)
				}
			}
			at := now.Add(3 * time.Second)
			r := backupWindowReport(claim, *complete.Completion, state.Sequence()+1, at, "rs0")
			switch fault {
			case "replica":
				r.Window.ReplicaSet = "foreign"
			case "backup":
				r.Window.Backup.MetadataSHA256 = strings.Repeat("f", 64)
			case "end regression":
				r.Window.End = complete.Completion.LastWrite
			case "size regression":
				r.Window.Bytes = 127
			case "empty":
				r.Window.Chunks = 0
			case "overflow":
				r.Window.Chunks = 4097
			case "digest":
				r.Window.IndexSHA256 = "bad"
			case "future clock":
				r.Window.ClusterTime.Seconds += 31
			case "old clock":
				r.Window.ClusterTime.Seconds -= 31
			case "stale":
				at = at.Add(31 * time.Second)
			case "mixed":
				r.PITR = bridge.PITR
			case "full span":
				at = complete.Completion.ObservedAt.Add(desired.PITRSpan() + time.Minute)
				r = backupWindowReport(claim, *complete.Completion, state.Sequence()+1, at, "rs0")
			case "expired":
				at = complete.Completion.ObservedAt.Add(pitrChunkWait(desired))
				r = backupWindowReport(claim, *complete.Completion, state.Sequence()+1, at, "rs0")
			}
			raw, _ := json.Marshal(r)
			final, err := state.Next(raw, claim, receipt, desired, "rs0", deadline, at)
			valid := fault == "valid" || fault == "full span"
			if (err == nil) != valid {
				t.Fatal("window decision", err)
			}
			if valid {
				if !final.WindowObserved() {
					t.Fatal("window not recorded")
				}
				r.Sequence++
				r.Window.ObservedAt = at.Add(time.Second)
				r.Window.Backup.ObservedAt = r.Window.ObservedAt
				raw, _ = json.Marshal(r)
				if _, err = final.Next(raw, claim, receipt, desired, "rs0", deadline, at.Add(time.Second)); err == nil {
					t.Fatal("post-window replay accepted")
				}
			}
		})
	}
}
