// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func resumeHistoryFixture(t *testing.T, action string) (*maintenanceSession, *os.Root, *os.Root, maintenanceStopSeal, ParsedMaintenanceRequest, time.Time) {
	t.Helper()
	s, root, dir, _ := engineStopJournalFixture(t, action)
	writeEngineStopFixture(t, s, 0, 3)
	_, _, last := writeEngineStopFixture(t, s, 1, 3)
	seal, err := s.draftStopSeal(priorBootID, last.RecordedAt.Add(time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	s.stopSealFile, err = s.writeMaintenanceStageFile(maintenanceStopSealName, seal)
	if err != nil || s.checkJournal() != nil {
		t.Fatal("sealed fixture", err)
	}
	// The short old host request has expired, but its unchanged acquisition
	// still has a live lease. The fresh request alone supplies new validity.
	now := s.request.request.ValidUntil.Add(time.Second)
	wire := s.request.request
	wire.IssuedAt, wire.ValidUntil = now, now.Add(time.Minute)
	next, err := ParseMaintenanceRequest(marshalMaintenance(t, wire), now)
	if err != nil {
		t.Fatal("fresh request fixture", err)
	}
	return s, root, dir, seal, next, now
}

func TestMaintenanceResumeHistoryReadsOriginalStopOnDifferentBoot(t *testing.T) {
	s, root, _, seal, next, now := resumeHistoryFixture(t, "restart")
	history, err := readMaintenanceResumeHistory(context.Background(), root, next, s.intent.AuthorizationSHA256, nextBootID, maintenanceResumeInputs{s.engineFiles, *s.services, s.backupBucket, s.backupPrefix}, now)
	if err != nil || !history.current(context.Background(), next, nextBootID, now) {
		t.Fatal("original sealed stop refused", err)
	}
	if s.request.fresh(now) || !s.request.prior.Fresh(now) {
		t.Fatal("test did not cross host-request expiry within the original lease")
	}
	if history.seal.StoppedBootID != seal.StoppedBootID || history.stopped.request.SHA256() != s.request.SHA256() ||
		history.stopped.gate != nil || history.stopped.native != nil || history.stopped.database != nil ||
		history.stopped.metadata != nil || history.stopped.api != nil || noMaintenanceFence(root) {
		t.Fatal("historical read obtained effect authority or cleared fence")
	}
	if history.current(context.Background(), next, priorBootID, now) ||
		history.current(context.Background(), next, nextBootID, next.request.ValidUntil) {
		t.Fatal("history escaped boot or request lifetime")
	}
}

func TestMaintenanceResumeHistoryRejectsJournalChanges(t *testing.T) {
	for _, fault := range []string{"missing seal", "missing outcome", "extra", "changed", "seal changed", "unknown seal record", "mode", "symlink"} {
		t.Run(fault, func(t *testing.T) {
			s, root, dir, seal, next, now := resumeHistoryFixture(t, "restart")
			var err error
			switch fault {
			case "missing seal":
				err = dir.Remove(maintenanceStopSealName)
			case "missing outcome":
				err = dir.Remove(maintenanceEngineStopNames[1][2])
			case "extra":
				err = dir.WriteFile("unexpected.json", []byte("{}"), 0600)
			case "changed":
				err = dir.WriteFile(maintenanceServiceStopNames[0][2], []byte("{}"), 0600)
			case "seal changed":
				seal.StoppedBootID = nextBootID
				raw, _ := json.Marshal(seal)
				err = dir.WriteFile(maintenanceStopSealName, raw, 0600)
			case "unknown seal record":
				seal.Records["../outside"] = strings.Repeat("a", 64)
				raw, _ := json.Marshal(seal)
				err = dir.WriteFile(maintenanceStopSealName, raw, 0600)
			case "mode":
				err = dir.Chmod(maintenanceStopSealName, 0644)
			case "symlink":
				err = dir.Rename(maintenanceStopSealName, "saved")
				if err == nil {
					err = dir.Symlink("saved", maintenanceStopSealName)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if history, err := readMaintenanceResumeHistory(context.Background(), root, next, s.intent.AuthorizationSHA256, nextBootID, maintenanceResumeInputs{s.engineFiles, *s.services, s.backupBucket, s.backupPrefix}, now); err == nil || history != nil || noMaintenanceFence(root) {
				t.Fatal("changed journal admitted or fence cleared", fault)
			}
		})
	}
}

func TestMaintenanceResumeHistoryPinsFilesAfterReading(t *testing.T) {
	s, root, dir, _, next, now := resumeHistoryFixture(t, "restart")
	history, err := readMaintenanceResumeHistory(context.Background(), root, next, s.intent.AuthorizationSHA256, nextBootID, maintenanceResumeInputs{s.engineFiles, *s.services, s.backupBucket, s.backupPrefix}, now)
	if err != nil {
		t.Fatal(err)
	}
	name := maintenanceEngineStopNames[1][2]
	raw := s.engineStopFiles[1][2].data
	if dir.Rename(name, "saved") != nil || dir.WriteFile(name, raw, 0600) != nil || dir.Remove("saved") != nil {
		t.Fatal("replace original outcome")
	}
	if history.current(context.Background(), next, nextBootID, now) || noMaintenanceFence(root) {
		t.Fatal("same-byte replacement retained history or cleared fence")
	}
}

// renewedAfterLeaseGap renews the sealed acquisition after its pre-stop lease
// ended, as a restart's controller does while the VM is down.
func renewedAfterLeaseGap(t *testing.T, s *maintenanceSession) (ParsedMaintenanceRequest, time.Time) {
	t.Helper()
	now := s.request.prior.ValidUntil().Add(time.Second)
	wire := s.request.request
	replace := func(name, value string) {
		pattern := regexp.MustCompile(`"` + name + `":"[^"]*"`)
		encoded, _ := json.Marshal(value)
		wire.Lock = pattern.ReplaceAll(wire.Lock, append([]byte(`"`+name+`":`), encoded...))
	}
	replace("heartbeatAt", now.Format(time.RFC3339Nano))
	replace("leaseUntil", now.Add(300*time.Second).Format(time.RFC3339Nano))
	wire.Lock = regexp.MustCompile(`"heartbeatSequence":[0-9]+`).ReplaceAll(wire.Lock, []byte(`"heartbeatSequence":2`))
	replace("recordSha256", "")
	replace("recordSha256", maintenanceDigest(wire.Lock))
	wire.LockGeneration = "1000"
	wire.IssuedAt, wire.ValidUntil = now, now.Add(time.Minute)
	next, err := ParseMaintenanceRequest(marshalMaintenance(t, wire), now)
	if err != nil || !next.fresh(now) || next.binding != s.request.binding || s.request.prior.Fresh(now) {
		t.Fatal("lease gap fixture did not isolate expired predecessor", err)
	}
	return next, now
}

// The VM is down longer than one lease at real provider speed. The controller's
// lock watcher, which cancels the restart on its first missed renewal, covers
// that gap, so a renewal of the same acquisition resumes even though the sealed
// observation's own lease has ended (owner decision 6 Dec 2026).
func TestMaintenanceResumeHistoryAcceptsRenewalAcrossTheStoppedGap(t *testing.T) {
	s, root, _, seal, _, _ := resumeHistoryFixture(t, "restart")
	next, now := renewedAfterLeaseGap(t, s)
	history, err := readMaintenanceResumeHistory(context.Background(), root, next, s.intent.AuthorizationSHA256, nextBootID, maintenanceResumeInputs{s.engineFiles, *s.services, s.backupBucket, s.backupPrefix}, now)
	if err != nil || !history.current(context.Background(), next, nextBootID, now) || !s.request.CanResume(next, seal.RecordedAt, now) {
		t.Fatal("renewal of the sealed acquisition across the stopped gap refused", err)
	}
	if s.request.CanResume(next, s.request.prior.ValidUntil(), now) {
		t.Fatal("predecessor not live at the seal accepted")
	}
}

func TestMaintenanceResumeHistoryRejectsWrongScopeAndStaleAuthority(t *testing.T) {
	for _, fault := range []string{"stop plan", "same boot", "invalid boot", "zero boot", "authorization", "backup bucket", "backup prefix", "expired", "clock reversal", "stale lease", "old request", "generation changed", "new acquisition", "canceled", "nil context"} {
		t.Run(fault, func(t *testing.T) {
			action := "restart"
			if fault == "stop plan" {
				action = "stop"
			}
			s, root, _, seal, next, now := resumeHistoryFixture(t, action)
			authorization, boot := s.intent.AuthorizationSHA256, nextBootID
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "same boot":
				boot = priorBootID
			case "invalid boot":
				boot = "unknown"
			case "zero boot":
				boot = "00000000-0000-0000-0000-000000000000"
			case "authorization":
				authorization = strings.Repeat("f", 64)
			case "backup bucket":
				s.backupBucket = "foreign-backup"
			case "backup prefix":
				s.backupPrefix = "foreign-prefix"
			case "expired":
				now = next.request.ValidUntil
			case "clock reversal":
				now = seal.RecordedAt.Add(-time.Second)
			case "stale lease":
				now = s.request.prior.ValidUntil()
			case "old request":
				next = s.request
				now = seal.RecordedAt
			case "generation changed":
				wire := next.request
				wire.LockGeneration = "1000"
				var err error
				next, err = ParseMaintenanceRequest(marshalMaintenance(t, wire), now)
				if err != nil {
					t.Fatal(err)
				}
			case "new acquisition":
				wire := maintenanceRequestFixture(t, next.review, now)
				var err error
				next, err = ParseMaintenanceRequest(marshalMaintenance(t, wire), now)
				if err != nil {
					t.Fatal(err)
				}
			case "canceled":
				cancel()
			case "nil context":
				ctx = nil
			}
			if history, err := readMaintenanceResumeHistory(ctx, root, next, authorization, boot, maintenanceResumeInputs{s.engineFiles, *s.services, s.backupBucket, s.backupPrefix}, now); err == nil || history != nil || noMaintenanceFence(root) {
				t.Fatal("wrong scope or expired authority admitted", fault)
			}
		})
	}
}
