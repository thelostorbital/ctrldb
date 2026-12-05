// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

func rewriteResumeRecord(t *testing.T, j *maintenanceResumeJournal, index int, payload any, at time.Time) {
	t.Helper()
	previous := ""
	if index > 0 {
		previous = maintenanceDigest(j.records[index-1].data)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	r := maintenanceResumeRecord{"HostMaintenanceResumeStageV1", j.operation, j.bootID,
		maintenanceResumeSteps[index], previous, body, at}
	raw, err := json.Marshal(r)
	if err != nil || j.child.WriteFile(resumeStepName(index), raw, 0600) != nil {
		t.Fatal("rewrite stage", index, err)
	}
	j.records[index].data = raw
}

func resumeBootHistoryFixture(t *testing.T, s *maintenanceResumeSession, at time.Time) (maintenanceEngineResumed, time.Time) {
	t.Helper()
	if s.root.Mkdir(bootRunsDirectory, 0700) != nil {
		t.Fatal("boot parent")
	}
	parent, err := openBootRuns(s.root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Close() }()
	if parent.Mkdir(s.bootID, 0700) != nil {
		t.Fatal("boot child")
	}
	child, err := openBootRun(parent, s.bootID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Close() }()
	files, authorization, manager := s.expected.engine, s.history.seal.AuthorizationSHA256, ":1.42"
	names := []string{files.ContainerdUnitName(), files.UnitName()}
	var raw [][]byte
	var loads []hostsystemd.LoadReceipt
	var started []hostsystemd.StartReceipt
	var completeAt time.Time
	for index, name := range bootSteps {
		step := bootStep{Schema: "HostBootStepV1", BootID: s.bootID, AuthorizationSHA256: authorization,
			EngineSHA256: files.SHA256(), Step: name, Manager: manager, ObservedAt: at}
		switch index {
		case 0:
			step.Manager = ""
		case 2, 3:
			step.Unit = names[index-2]
			step.Load = &hostsystemd.LoadReceipt{Schema: "HostUnitLoadV1", EngineSHA256: files.SHA256(),
				Manager: manager, Unit: step.Unit, ObjectPath: bootUnitPath(step.Unit), Referenced: true,
				SettingsVerified: true, ObservedAt: at}
			loads = append(loads, *step.Load)
		case 5, 8:
			step.Unit = names[(index-5)/3]
		case 6, 7, 9, 10:
			slot := (index - 6) / 3
			step.Unit = names[slot]
			job := uint32(slot + 1)
			step.Start = &hostsystemd.StartReceipt{Schema: "HostUnitStartV1", EngineSHA256: files.SHA256(),
				Manager: manager, Unit: step.Unit, JobPath: bootJobPath(job), JobID: job, ObservedAt: at}
			if index == 7 || index == 10 {
				step.Start.Result, step.Start.RunningVerified = "done", true
				step.Start.MainPID, step.Start.InvocationID = uint32(100+slot), strings.Repeat("1", 32)
				started = append(started, *step.Start)
			}
		case 11:
			health := s.completionHealth.Health.Health
			step.Health = &health
			step.ObservedAt = s.completionHealth.RecordedAt.Add(time.Millisecond)
		case 12:
			step.ObservedAt = s.completionHealth.RecordedAt.Add(2 * time.Millisecond)
			completeAt = step.ObservedAt
		}
		if writeStageRecord(child, bootStepName(index), step) != nil {
			t.Fatal("boot record", index)
		}
		encoded, _ := json.Marshal(step)
		raw = append(raw, encoded)
	}
	prefix, _ := json.Marshal(raw[:11])
	return maintenanceEngineResumed{"HostMaintenanceEngineResumedV1", s.request.review.OperationID, s.bootID,
		authorization, files.SHA256(), maintenanceDigest(prefix), loads, started, at}, completeAt
}

func verifiedResumeHistoryFixture(t *testing.T) (*maintenanceResumeSession, time.Time) {
	t.Helper()
	s, _ := completionHealthFixture(t)
	old := s.history.stopped
	s.expected = maintenanceResumeInputs{old.engineFiles, *old.services, old.backupBucket, old.backupPrefix}
	at := s.request.request.IssuedAt
	engine, now := resumeBootHistoryFixture(t, s, at)
	j := s.journal
	rewriteResumeRecord(t, j, 1, engine, at)
	for index := range 2 {
		var stopped maintenanceServiceStoppedRecord
		if !decodeAutomationRecord(old.serviceStopFiles[1-index][2].data, &stopped) {
			t.Fatal("stopped service")
		}
		intent := hostdocker.ServiceResumeIntent{Schema: "HostServiceResumeIntentV1", Stopped: stopped.Receipt, DaemonPID: 101, ObservedAt: at,
			ExpiresAt: s.request.request.ValidUntil.Truncate(time.Second)}
		ack := hostdocker.ServiceResumeReceipt{Schema: "HostServiceResumeV1", Intent: intent, AcknowledgedAt: at}
		running := stopped.Receipt.Signal.Intent.Running
		running.PID, running.ProviderStartedAt, running.ObservedAt = 1234+index, at, at
		result := hostdocker.ServiceResumedReceipt{Schema: "HostServiceResumedV1", Start: ack, Running: running}
		for offset, payload := range []any{intent, ack, result} {
			rewriteResumeRecord(t, j, 2+3*index+offset, payload, at)
		}
	}
	s.health.Health.EffectiveTLSExpiresAt = at.Add(time.Hour)
	s.health.Paused.ObservedAt, s.health.Paused.Paused.Storage.ObservedAt = at, at
	s.health.RecoveryInput.Window.ClusterTime.Seconds = uint32(at.Unix())
	s.health.Paused.Paused.Storage.ClusterTime = s.health.RecoveryInput.Window.ClusterTime
	s.health.Paused.Window = s.health.RecoveryInput.Window
	if !validHistoricalResumeHealth(s, *s.health, at) {
		t.Fatal("paused health fixture")
	}
	rewriteResumeRecord(t, j, 8, s.health, at)
	var record maintenanceResumeRecord
	var pitr maintenanceResumePITRIntent
	if !decodeAutomationRecord(j.records[9].data, &record) || !decodeAutomationRecord(record.Payload, &pitr) {
		t.Fatal("pitr intent")
	}
	rawHealth, _ := json.Marshal(s.health)
	pitr.Recovery.HealthSHA256 = maintenanceDigest(rawHealth)
	pitr.Recovery.PITR.InputSHA256 = s.health.RecoveryInput.SHA256()
	pitr.Recovery.Route.InputSHA256 = s.health.RecoveryInput.SHA256()
	rawPITR, _ := json.Marshal(pitr.Recovery.PITR)
	pitr.Recovery.Route.ByteReceiptSHA256 = maintenanceDigest(rawPITR)
	pitr.Intent.Previous.Storage.ObservedAt = at.Add(4 * time.Second)
	s.pitrAuthority.intent = &pitr.Intent
	rewriteResumeRecord(t, j, 9, pitr, at.Add(4*time.Second))
	var outcome maintenanceResumePITROutcome
	if !decodeAutomationRecord(j.records[10].data, &record) || !decodeAutomationRecord(record.Payload, &outcome) {
		t.Fatal("pitr outcome")
	}
	outcome.IntentSHA256 = maintenanceDigest(j.records[9].data)
	outcome.State.Storage.ObservedAt = at.Add(4 * time.Second)
	rewriteResumeRecord(t, j, 10, outcome, at.Add(4*time.Second))
	s.recovered.PITROutcomeSHA256 = maintenanceDigest(j.records[10].data)
	s.recovered.Health.ObservedAt = at.Add(4 * time.Second)
	rewriteResumeRecord(t, j, 11, s.recovered, s.recovered.RecordedAt)
	recoveredRaw, _ := json.Marshal(s.recovered)
	s.completionHealth.Recovery.HealthSHA256 = maintenanceDigest(recoveredRaw)
	s.completionHealth.Health.PITROutcomeSHA256 = s.recovered.PITROutcomeSHA256
	rewriteResumeRecord(t, j, 12, s.completionHealth, s.completionHealth.RecordedAt)
	if j.revalidate() != nil {
		t.Fatal("history structure")
	}
	return s, now
}

func TestMaintenanceResumeHistoryVerifiesWholeSemanticPrefix(t *testing.T) {
	s, now := verifiedResumeHistoryFixture(t)
	result, digest, err := verifyMaintenanceResumeHistory(context.Background(), s.journal, s.history, s.expected, now)
	if err != nil || result.BootID != s.bootID || result.Health != s.completionHealth.Health.Health || !hashPattern.MatchString(digest) {
		t.Fatal("complete semantic history refused", err)
	}
	read, err := readMaintenanceResumeJournal(s.root, s.request.review.OperationID, s.bootID, false)
	if err != nil {
		t.Fatal("reopen", err)
	}
	defer read.close()
	if _, _, err := verifyMaintenanceResumeHistory(context.Background(), read, s.history, s.expected, now.Add(time.Hour)); err != nil {
		t.Fatal("historical validation incorrectly required current authorization", err)
	}
	if _, err := readMaintenanceResumeJournal(s.root, s.request.review.OperationID, s.bootID, true); err == nil {
		t.Fatal("prefix adopted as completed journal")
	}
	if s.native != nil || s.gate != nil || noMaintenanceFence(s.root) {
		t.Fatal("historical verification obtained live custody or cleared fence")
	}
}

func TestMaintenanceResumeHistoryRejectsIncompleteAndRehashedPayloads(t *testing.T) {
	s, now := verifiedResumeHistoryFixture(t)
	original := make([][]byte, len(s.journal.records))
	for index, file := range s.journal.records {
		original[index] = append([]byte(nil), file.data...)
	}
	for index := range original {
		t.Run(maintenanceResumeSteps[index], func(t *testing.T) {
			// Replace a payload with an empty object and recompute every wrapper
			// hash. Structural validity must not substitute for stage semantics.
			for stage, raw := range original {
				var record maintenanceResumeRecord
				if !decodeAutomationRecord(raw, &record) {
					t.Fatal("fixture")
				}
				var payload any = record.Payload
				if stage == index {
					payload = struct{}{}
				}
				rewriteResumeRecord(t, s.journal, stage, payload, record.RecordedAt)
			}
			if s.journal.revalidate() != nil {
				t.Fatal("fixture structural chain")
			}
			if _, _, err := verifyMaintenanceResumeHistory(context.Background(), s.journal, s.history, s.expected, now); err == nil {
				t.Fatal("empty stage payload accepted")
			}
		})
	}
}

func TestMaintenanceResumeJournalReadRejectsOrphansAndReplacements(t *testing.T) {
	for _, fault := range []string{"missing", "unknown", "symlink", "writable", "replaced after read", "foreign operation", "foreign boot"} {
		t.Run(fault, func(t *testing.T) {
			s, _ := verifiedResumeHistoryFixture(t)
			j := s.journal
			operation, boot := j.operation, j.bootID
			switch fault {
			case "missing":
				if j.child.Remove(resumeStepName(9)) != nil {
					t.Fatal("remove")
				}
			case "unknown":
				if j.child.WriteFile("unknown", []byte("{}"), 0600) != nil {
					t.Fatal("write")
				}
			case "symlink":
				if j.child.Rename(resumeStepName(9), "saved") != nil || j.child.Symlink("saved", resumeStepName(9)) != nil {
					t.Fatal("symlink")
				}
			case "writable":
				if j.child.Chmod(resumeStepName(9), 0666) != nil {
					t.Fatal("mode")
				}
			case "foreign operation":
				operation = "op-" + strings.Repeat("b", 16)
			case "foreign boot":
				boot = priorBootID
			}
			read, err := readMaintenanceResumeJournal(s.root, operation, boot, false)
			if fault == "replaced after read" {
				if err != nil {
					t.Fatal(err)
				}
				defer read.close()
				name := resumeStepName(9)
				if j.child.Rename(name, "saved") != nil ||
					j.child.WriteFile(name, j.records[9].data, 0600) != nil || j.child.Remove("saved") != nil {
					t.Fatal("replace")
				}
				if read.revalidate() == nil {
					t.Fatal("replaced inode admitted")
				}
			} else if err == nil {
				read.close()
				t.Fatal("invalid journal read")
			}
			if noMaintenanceFence(s.root) {
				t.Fatal("failed read cleared fence")
			}
		})
	}
}

func TestMaintenanceResumeHistoryRejectsDifferentValidBootReceipts(t *testing.T) {
	s, now := verifiedResumeHistoryFixture(t)
	parent, err := openBootRuns(s.root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Close() }()
	child, err := openBootRun(parent, s.bootID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Close() }()
	for _, index := range []int{10, 11} {
		name := bootStepName(index)
		raw, err := readEnrollmentFile(child, name, 8192)
		var step bootStep
		if err != nil || !decodeAutomationRecord(raw, &step) {
			t.Fatal("boot fixture")
		}
		if index == 10 {
			step.Start.MainPID++
		} else {
			step.Health.EffectiveTLSExpiresAt = step.Health.EffectiveTLSExpiresAt.Add(time.Minute)
		}
		changed, _ := json.Marshal(step)
		if child.WriteFile(name, changed, 0600) != nil {
			t.Fatal("change boot receipt")
		}
		if verifyBootHistory(child, s.bootID, s.history.seal.AuthorizationSHA256, s.expected.engine, now) != nil {
			t.Fatal("test must retain a standalone valid boot history")
		}
		if _, _, err := verifyMaintenanceResumeHistory(context.Background(), s.journal, s.history, s.expected, now); err == nil {
			t.Fatal("different valid boot evidence substituted for resumed boot", index)
		}
		if child.WriteFile(name, raw, 0600) != nil {
			t.Fatal("restore fixture")
		}
	}
	if _, _, err := verifyMaintenanceResumeHistory(context.Background(), s.journal, s.history, s.expected, now); err != nil {
		t.Fatal("original history no longer valid", err)
	}
}
