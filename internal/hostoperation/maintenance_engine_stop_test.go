// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

func engineStopJournalFixture(t *testing.T, action ...string) (*maintenanceSession, *os.Root, *os.Root, maintenanceEngineStopIntentRecord) {
	t.Helper()
	s, root, dir, _ := serviceStopJournalFixture(t, action...)
	writeServiceStopFixture(t, s, 0, 3)
	_, _, last := writeServiceStopFixture(t, s, 1, 3)
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	s.engineFiles, err = host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	r := maintenanceEngineStopIntentRecord{"HostMaintenanceEngineStopIntentV1", s.intent.OperationID, s.request.SHA256(), maintenanceDigest(s.providerBoundaryFile.data), [2]string{maintenanceDigest(s.serviceStopFiles[0][2].data), maintenanceDigest(s.serviceStopFiles[1][2].data)}, s.engineFiles.SHA256(), ":1.42", s.engineStopUnits(), last.Receipt.Signal.Intent.ExpiresAt, last.RecordedAt.Add(time.Second)}
	if !s.validEngineStopIntent(r) {
		t.Fatal("invalid engine intent fixture")
	}
	file, err := s.writeMaintenanceStageFile(maintenanceEngineStopIntentName, r)
	if err != nil {
		t.Fatal(err)
	}
	s.engineStopIntentFile = file
	if s.checkJournal() != nil {
		t.Fatal("engine intent journal refused")
	}
	return s, root, dir, r
}

func engineStopRecordFixture(t *testing.T, s *maintenanceSession, index int) (maintenanceEngineStopUnitRecord, maintenanceEngineStopOutcomeRecord, maintenanceEngineStopOutcomeRecord) {
	t.Helper()
	var intent maintenanceEngineStopIntentRecord
	if !decodeAutomationRecord(s.engineStopIntentFile.data, &intent) {
		t.Fatal("engine intent fixture")
	}
	previous, at := maintenanceDigest(s.engineStopIntentFile.data), intent.RecordedAt.Add(time.Second)
	if index == 1 {
		var completed maintenanceEngineStopOutcomeRecord
		if s.engineStopFiles[0][2] == nil || !decodeAutomationRecord(s.engineStopFiles[0][2].data, &completed) {
			t.Fatal("prior completion fixture")
		}
		previous, at = maintenanceDigest(s.engineStopFiles[0][2].data), completed.RecordedAt.Add(time.Second)
	}
	unit := maintenanceEngineStopUnitRecord{"HostMaintenanceEngineStopUnitIntentV1", s.intent.OperationID, maintenanceDigest(s.engineStopIntentFile.data), previous, intent.Units[index], uint32(123 + index), strings.Repeat("a", 32), at}
	raw, err := json.Marshal(unit)
	if err != nil {
		t.Fatal(err)
	}
	receipt := hostsystemd.StopReceipt{Schema: "HostUnitStopV1", EngineSHA256: intent.EngineSHA256, Manager: intent.Manager, Unit: unit.Unit, OriginalPID: unit.PID, OriginalInvocation: unit.Invocation, JobID: uint32(42 + index), JobPath: "/org/freedesktop/systemd1/job/" + strconv.Itoa(42+index), ObservedAt: at.Add(time.Second)}
	queued := maintenanceEngineStopOutcomeRecord{"HostMaintenanceEngineStopQueuedV1", s.intent.OperationID, maintenanceDigest(raw), receipt, at.Add(2 * time.Second)}
	raw, err = json.Marshal(queued)
	if err != nil {
		t.Fatal(err)
	}
	receipt.Result, receipt.StoppedVerified, receipt.ObservedAt = "done", true, at.Add(3*time.Second)
	completed := maintenanceEngineStopOutcomeRecord{"HostMaintenanceEngineStopCompletedV1", s.intent.OperationID, maintenanceDigest(raw), receipt, at.Add(4 * time.Second)}
	return unit, queued, completed
}

func writeEngineStopFixture(t *testing.T, s *maintenanceSession, index, count int) (maintenanceEngineStopUnitRecord, maintenanceEngineStopOutcomeRecord, maintenanceEngineStopOutcomeRecord) {
	t.Helper()
	unit, queued, completed := engineStopRecordFixture(t, s, index)
	for stage, r := range []any{unit, queued, completed} {
		if stage >= count {
			break
		}
		file, err := s.writeMaintenanceStageFile(maintenanceEngineStopNames[index][stage], r)
		if err != nil {
			t.Fatal(err)
		}
		s.engineStopFiles[index][stage] = file
		if s.checkJournal() != nil {
			t.Fatal("engine stop stage refused", index, stage)
		}
	}
	return unit, queued, completed
}

func TestMaintenanceEngineStopJournalBindsRecoveryAndOrderedInvocations(t *testing.T) {
	s, root, _, intent := engineStopJournalFixture(t)
	first, queued, completed := writeEngineStopFixture(t, s, 0, 3)
	second, _, _ := writeEngineStopFixture(t, s, 1, 3)
	if s.checkJournal() != nil || noMaintenanceFence(root) {
		t.Fatal("completed engine stop cleared fence")
	}
	// The engine stop has its own controller provider check (owner decision
	// 2026-12-20): the host bounds it by the signed request and the route
	// bytes, not by the services' clean-exit capabilities.
	var route maintenanceRouteBytesRecord
	if !decodeAutomationRecord(s.routeBytesFile.data, &route) {
		t.Fatal("route fixture")
	}
	expected := s.request.request.ValidUntil
	if route.Route.ValidUntil.Before(expected) {
		expected = route.Route.ValidUntil
	}
	expected = expected.Truncate(time.Second)
	if until, err := s.engineStopDeadline(intent.RecordedAt); err != nil || until != expected {
		t.Fatal("bounded engine deadline refused", err)
	}
	if _, err := s.engineStopDeadline(expected); err == nil {
		t.Fatal("expired engine stop admitted")
	}
	for name, alter := range map[string]func(*maintenanceEngineStopIntentRecord){
		"wrong request":  func(v *maintenanceEngineStopIntentRecord) { v.RequestSHA256 = strings.Repeat("0", 64) },
		"wrong provider": func(v *maintenanceEngineStopIntentRecord) { v.ProviderBoundarySHA256 = strings.Repeat("0", 64) },
		"wrong service":  func(v *maintenanceEngineStopIntentRecord) { v.ServicesSHA256[0] = strings.Repeat("0", 64) },
		"wrong engine":   func(v *maintenanceEngineStopIntentRecord) { v.EngineSHA256 = strings.Repeat("0", 64) },
		"wrong manager":  func(v *maintenanceEngineStopIntentRecord) { v.Manager = "org.freedesktop.systemd1" },
		"wrong order":    func(v *maintenanceEngineStopIntentRecord) { v.Units[0], v.Units[1] = v.Units[1], v.Units[0] },
		"expired":        func(v *maintenanceEngineStopIntentRecord) { v.ExpiresAt = v.RecordedAt.Truncate(time.Second) },
		"extended": func(v *maintenanceEngineStopIntentRecord) {
			v.ExpiresAt = v.RecordedAt.Add(MaintenanceRequestLifetime + 2*time.Second).Truncate(time.Second)
		},
		"old": func(v *maintenanceEngineStopIntentRecord) { v.RecordedAt = v.RecordedAt.Add(-time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := intent
			alter(&bad)
			if s.validEngineStopIntent(bad) {
				t.Fatal("invalid engine intent accepted")
			}
		})
	}
	for index, original := range []maintenanceEngineStopUnitRecord{first, second} {
		for name, alter := range map[string]func(*maintenanceEngineStopUnitRecord){
			"wrong unit":      func(v *maintenanceEngineStopUnitRecord) { v.Unit = "foreign.service" },
			"wrong preceding": func(v *maintenanceEngineStopUnitRecord) { v.PreviousSHA256 = strings.Repeat("0", 64) },
			"wrong intent":    func(v *maintenanceEngineStopUnitRecord) { v.IntentSHA256 = strings.Repeat("0", 64) },
			"PID":             func(v *maintenanceEngineStopUnitRecord) { v.PID = 1 },
			"invocation":      func(v *maintenanceEngineStopUnitRecord) { v.Invocation = strings.Repeat("0", 32) },
			"expired":         func(v *maintenanceEngineStopUnitRecord) { v.RecordedAt = intent.ExpiresAt },
		} {
			t.Run(name+strconv.Itoa(index), func(t *testing.T) {
				bad := original
				alter(&bad)
				if s.validEngineStopUnit(index, bad, intent) {
					t.Fatal("invalid unit intent accepted")
				}
			})
		}
	}
	badPID := first
	badPID.PID++
	if s.validEngineStopUnit(0, badPID, intent) {
		t.Fatal("engine daemon differs from service stop daemon")
	}
	badQueue := queued
	badQueue.Receipt.JobPath = "/org/freedesktop/systemd1/job/999"
	if validEngineStopQueued(badQueue, first, intent, queued.PreviousSHA256) {
		t.Fatal("foreign job accepted")
	}
	for _, fault := range []string{"wrong job", "old observation", "false success", "unknown result"} {
		bad := completed
		switch fault {
		case "wrong job":
			bad.Receipt.JobID++
		case "old observation":
			bad.Receipt.ObservedAt = queued.RecordedAt.Add(-time.Nanosecond)
		case "false success":
			bad.Receipt.Result = "failed"
		case "unknown result":
			bad.Receipt.Result = "unknown"
			bad.Receipt.StoppedVerified = false
		}
		if validEngineStopCompleted(bad, queued, completed.PreviousSHA256) {
			t.Fatal("invalid completed outcome accepted", fault)
		}
	}
	s.engineStopFiles[0][2] = nil
	if s.validEngineStopUnit(1, second, intent) || s.checkJournal() == nil {
		t.Fatal("containerd accepted on queued daemon stop alone")
	}
}

func TestMaintenanceEngineStopJournalPinsEveryFile(t *testing.T) {
	for _, fault := range []string{"missing", "replaced", "changed", "extra"} {
		for target := 0; target < 7; target++ {
			t.Run(fault+strconv.Itoa(target), func(t *testing.T) {
				s, root, dir, _ := engineStopJournalFixture(t)
				writeEngineStopFixture(t, s, 0, 3)
				writeEngineStopFixture(t, s, 1, 3)
				name, file := maintenanceEngineStopIntentName, s.engineStopIntentFile
				if target > 0 {
					index, stage := (target-1)/3, (target-1)%3
					name, file = maintenanceEngineStopNames[index][stage], s.engineStopFiles[index][stage]
				}
				var err error
				switch fault {
				case "missing":
					err = dir.Remove(name)
				case "replaced":
					err = dir.Rename(name, "saved")
					if err == nil {
						err = dir.WriteFile(name, file.data, 0600)
					}
				case "changed":
					err = dir.WriteFile(name, []byte(`{}`), 0600)
				case "extra":
					err = dir.WriteFile("foreign.json", []byte(`{}`), 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				if s.checkJournal() == nil || noMaintenanceFence(root) {
					t.Fatal("modified engine journal admitted or fence removed")
				}
			})
		}
	}
}

func TestMaintenanceEngineStopOutcomesRemainAuditableWithoutAuthority(t *testing.T) {
	for _, result := range []string{"done", "failed", "done unverified"} {
		t.Run(result, func(t *testing.T) {
			s, root, _, intent := engineStopJournalFixture(t)
			_, queued, completed := writeEngineStopFixture(t, s, 0, 1)
			a := &maintenanceEngineStopAuthority{session: s, until: intent.ExpiresAt, intent: &intent, beforeAttempted: true, unitAttempted: [2]bool{true, false}}
			s.failed = true
			if err := a.RecordStopQueued(context.Background(), queued.Receipt); err != nil {
				t.Fatal("lost acknowledged outcome", err)
			}
			completed.Receipt.ObservedAt = time.Now().UTC()
			if result != "done" {
				completed.Receipt.StoppedVerified = false
			}
			if result == "failed" {
				completed.Receipt.Result = "failed"
			}
			if err := a.RecordStopCompleted(context.Background(), completed.Receipt); err != nil {
				t.Fatal("lost completed outcome", err)
			}
			if a.RecordStopQueued(context.Background(), queued.Receipt) == nil || a.RecordStopCompleted(context.Background(), completed.Receipt) == nil || a.RevalidateStop(context.Background()) == nil || s.checkJournal() != nil || noMaintenanceFence(root) {
				t.Fatal("audit callback retried or revived authority")
			}
			if result != "done" {
				second, _, _ := engineStopRecordFixture(t, s, 1)
				if s.validEngineStopUnit(1, second, intent) {
					t.Fatal("failed exit admitted containerd stop")
				}
			}
		})
	}
}

func TestMaintenanceEngineStopMissingNativeCustodyHasNoEffects(t *testing.T) {
	s, root, _, intent := engineStopJournalFixture(t)
	a := &maintenanceEngineStopAuthority{session: s, until: intent.ExpiresAt}
	if a.BeforeStop(context.Background(), intent.EngineSHA256, intent.Manager, intent.Units[:]) == nil {
		t.Fatal("missing native custody admitted engine stop")
	}
	if result, err := s.stopEngine(context.Background()); err == nil || result.Schema != "" || !s.failed || s.engineStopFiles[0][0] != nil || noMaintenanceFence(root) {
		t.Fatal("missing native custody produced effects or removed fence")
	}
}

func TestMaintenanceEngineStopOutcomeRefusalsCannotRetry(t *testing.T) {
	for _, fault := range []string{"wrong PID", "wrong job", "wrong manager", "canceled", "nil context"} {
		t.Run(fault, func(t *testing.T) {
			s, root, _, intent := engineStopJournalFixture(t)
			_, queued, _ := writeEngineStopFixture(t, s, 0, 1)
			a := &maintenanceEngineStopAuthority{session: s, until: intent.ExpiresAt, intent: &intent, beforeAttempted: true, unitAttempted: [2]bool{true, false}}
			bad := queued.Receipt
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "wrong PID":
				bad.OriginalPID++
			case "wrong job":
				bad.JobID++
			case "wrong manager":
				bad.Manager = ":1.999"
			case "canceled":
				cancel()
			case "nil context":
				ctx = nil
			}
			if a.RecordStopQueued(ctx, bad) == nil || s.engineStopFiles[0][1] != nil {
				t.Fatal("invalid queued outcome accepted")
			}
			if a.RecordStopQueued(context.Background(), queued.Receipt) == nil || s.engineStopFiles[0][1] != nil || s.checkJournal() != nil || noMaintenanceFence(root) {
				t.Fatal("refused outcome retried or fence removed")
			}
		})
	}
}
