// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

const priorBootID = "11111111-1111-1111-1111-111111111111"
const nextBootID = "22222222-2222-2222-2222-222222222222"

func bootJournalFixture(t *testing.T) (*os.Root, *bootJournal, host.EngineFiles, string) {
	t.Helper()
	root, config := bootFilesFixture(t)
	layout, err := hostlayout.New(config.StackDirectory, config.DataMount)
	if err != nil {
		t.Fatal(err)
	}
	files, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	authorization := strings.Repeat("a", 64)
	gate, err := listenAutomationGate(context.Background(), automationGateTestAddress(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gate.close() })
	j, err := newBootJournal(context.Background(), gate, root, priorBootID, authorization, files)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.close)
	return root, j, files, authorization
}

func recordCompletedBootFixture(t *testing.T, j *bootJournal, files host.EngineFiles, authorization string) {
	t.Helper()
	manager := ":1.42"
	names := []string{files.ContainerdUnitName(), files.UnitName()}
	var first bootStep
	if err := json.Unmarshal(j.raw[0], &first); err != nil {
		t.Fatal(err)
	}
	started := first.ObservedAt
	for i := 1; i < len(bootSteps); i++ {
		at := started
		step := bootStep{Step: bootSteps[i], Manager: manager, ObservedAt: at}
		switch i {
		case 2, 3:
			unit := names[i-2]
			step.Unit = unit
			step.Load = &hostsystemd.LoadReceipt{Schema: "HostUnitLoadV1", EngineSHA256: files.SHA256(), Manager: manager, Unit: unit, ObjectPath: bootUnitPath(unit), Referenced: true, SettingsVerified: true, ObservedAt: at}
		case 5, 8:
			step.Unit = names[(i-5)/3]
		case 6, 7, 9, 10:
			slot := (i - 6) / 3
			if i == 7 {
				slot = 0
			}
			if i == 10 {
				slot = 1
			}
			unit := names[slot]
			step.Unit = unit
			job := uint32(slot + 1)
			r := hostsystemd.StartReceipt{Schema: "HostUnitStartV1", EngineSHA256: files.SHA256(), Manager: manager, Unit: unit, JobPath: bootJobPath(job), JobID: job, ObservedAt: at}
			if i == 7 || i == 10 {
				r.Result = "done"
				r.RunningVerified = true
				r.MainPID = uint32(100 + slot)
				r.InvocationID = strings.Repeat("1", 32)
			}
			step.Start = &r
		case 11:
			step.Health = &DatabaseHealthObservation{Schema: "HostDatabaseHealthV1", AuthorizationSHA256: authorization, PrimaryAvailable: true, PBMAgentAvailable: true, PBMStorageReachable: true, PBMStorageConfigured: true, ObservedAt: at, EffectiveTLSExpiresAt: at.Add(time.Hour)}
		}
		if err := j.record(context.Background(), step); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
}
func bootUnitPath(unit string) string {
	// The exact systemd path is derived from the known fixed service name.
	var out strings.Builder
	out.WriteString("/org/freedesktop/systemd1/unit/")
	for _, r := range []byte(unit) {
		switch r {
		case '-':
			out.WriteString("_2d")
		case '.':
			out.WriteString("_2e")
		case '_':
			out.WriteString("_5f")
		default:
			out.WriteByte(r)
		}
	}
	return out.String()
}
func bootJobPath(job uint32) string {
	if job == 1 {
		return "/org/freedesktop/systemd1/job/1"
	}
	return "/org/freedesktop/systemd1/job/2"
}

func TestBootJournalAcceptsOnlyCompletePriorBootAndNewBootID(t *testing.T) {
	root, j, files, authorization := bootJournalFixture(t)
	if inspectPriorBootRuns(root, nextBootID, authorization, files) == nil {
		t.Fatal("partial prior run admitted")
	}
	recordCompletedBootFixture(t, j, files, authorization)
	if err := inspectPriorBootRuns(root, nextBootID, authorization, files); err != nil {
		t.Fatal("completed prior run refused", err)
	}
	if inspectPriorBootRuns(root, priorBootID, authorization, files) == nil {
		t.Fatal("same boot retried")
	}
	if inspectPriorBootRuns(root, nextBootID, strings.Repeat("b", 64), files) == nil {
		t.Fatal("foreign authorization adopted")
	}
	next, err := newBootJournal(context.Background(), j.gate, root, nextBootID, authorization, files)
	if err != nil {
		t.Fatal(err)
	}
	defer next.close()
	if next.next != 1 || inspectPriorBootRuns(root, "33333333-3333-3333-3333-333333333333", authorization, files) == nil {
		t.Fatal("incomplete current boot not fenced")
	}
}

func TestCurrentBootRequiresCompletedStartupAfterActivationBoot(t *testing.T) {
	root, config := bootFilesFixture(t)
	layout, err := hostlayout.New(config.StackDirectory, config.DataMount)
	if err != nil {
		t.Fatal(err)
	}
	files, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	authorization := strings.Repeat("a", 64)
	if err := currentBootAuthorizedAt(root, priorBootID, priorBootID, authorization, files); err != nil {
		t.Fatal("original activation boot refused", err)
	}
	if currentBootAuthorizedAt(root, priorBootID, nextBootID, authorization, files) == nil {
		t.Fatal("new boot without startup admitted")
	}
	gate, err := listenAutomationGate(context.Background(), automationGateTestAddress(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gate.close() }()
	journal, err := newBootJournal(context.Background(), gate, root, nextBootID, authorization, files)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.close()
	if currentBootAuthorizedAt(root, priorBootID, nextBootID, authorization, files) == nil || currentBootAuthorizedAt(root, nextBootID, nextBootID, authorization, files) == nil {
		t.Fatal("partial current boot admitted")
	}
	recordCompletedBootFixture(t, journal, files, authorization)
	if err := currentBootAuthorizedAt(root, priorBootID, nextBootID, authorization, files); err != nil {
		t.Fatal("complete new boot refused", err)
	}
	if currentBootAuthorizedAt(root, priorBootID, nextBootID, strings.Repeat("b", 64), files) == nil || currentBootAuthorizedAt(root, priorBootID, "invalid", authorization, files) == nil {
		t.Fatal("foreign startup admitted")
	}
	if err := journal.child.Remove(bootStepName(12)); err != nil {
		t.Fatal(err)
	}
	if currentBootAuthorizedAt(root, priorBootID, nextBootID, authorization, files) == nil {
		t.Fatal("removed completion admitted")
	}
}

func TestCurrentBootRejectsForgedCompletedReceipts(t *testing.T) {
	for _, fault := range []string{"foreign manager", "wrong engine", "wrong start job", "missing primary", "early health"} {
		t.Run(fault, func(t *testing.T) {
			root, journal, files, authorization := bootJournalFixture(t)
			recordCompletedBootFixture(t, journal, files, authorization)
			if err := currentBootAuthorizedAt(root, nextBootID, priorBootID, authorization, files); err != nil {
				t.Fatal("valid completed fixture refused", err)
			}
			index := 10
			if fault == "missing primary" || fault == "early health" {
				index = 11
			}
			name := bootStepName(index)
			var step bootStep
			if raw, err := journal.child.ReadFile(name); err != nil || json.Unmarshal(raw, &step) != nil {
				t.Fatal("invalid fixture", err)
			}
			switch fault {
			case "foreign manager":
				step.Manager = ":1.99"
			case "wrong engine":
				step.EngineSHA256 = strings.Repeat("b", 64)
			case "wrong start job":
				step.Start.JobID++
			case "missing primary":
				step.Health.PrimaryAvailable = false
			case "early health":
				step.Health.ObservedAt = step.ObservedAt.Add(-time.Minute)
			}
			raw, err := json.Marshal(step)
			if err != nil || journal.child.WriteFile(name, raw, 0600) != nil {
				t.Fatal("failed to write fault", err)
			}
			if currentBootAuthorizedAt(root, nextBootID, priorBootID, authorization, files) == nil {
				t.Fatal("forged completed boot admitted")
			}
		})
	}
}

func TestBootJournalRejectsTamperAndForeignEntries(t *testing.T) {
	for _, fault := range []string{"missing", "extra", "foreign dir", "unknown field", "changed receipt", "mode", "symlink", "replaced file", "replaced directory"} {
		t.Run(fault, func(t *testing.T) {
			root, j, files, authorization := bootJournalFixture(t)
			recordCompletedBootFixture(t, j, files, authorization)
			parent := j.parent
			child := j.child
			name := bootStepName(11)
			raw, err := child.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "missing":
				err = child.Remove(name)
			case "extra":
				err = child.WriteFile("foreign", []byte("x"), 0600)
			case "foreign dir":
				err = parent.Mkdir("foreign", 0700)
			case "unknown field":
				err = child.Chmod(name, 0600)
				if err == nil {
					err = child.WriteFile(name, append([]byte("{\"unknown\":true,"), raw[1:]...), 0600)
				}
			case "changed receipt":
				var r bootStep
				_ = json.Unmarshal(raw, &r)
				r.Health.PrimaryAvailable = false
				raw, _ = json.Marshal(r)
				err = child.WriteFile(name, raw, 0600)
			case "mode":
				err = child.Chmod(name, 0644)
			case "symlink":
				err = child.Rename(name, "saved")
				if err == nil {
					err = child.Symlink("saved", name)
				}
			case "replaced file":
				err = child.Rename(name, "saved")
				if err == nil {
					err = child.WriteFile(name, raw, 0600)
				}
			case "replaced directory":
				err = parent.Rename(priorBootID, priorBootID+".saved")
				if err == nil {
					err = parent.Mkdir(priorBootID, 0700)
				}
				if err == nil {
					err = parent.WriteFile(priorBootID+"/foreign", []byte("x"), 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if inspectPriorBootRuns(root, nextBootID, authorization, files) == nil {
				t.Fatal("tampered prior history admitted")
			}
			if fault == "replaced file" {
				if j.revalidate() == nil {
					t.Fatal("same bytes replacement retained current handle")
				}
			}
			if fault == "missing" {
				if _, err := child.Lstat(name); !os.IsNotExist(err) {
					t.Fatal("record unexpectedly present")
				}
			}
		})
	}
}

func TestBootJournalCurrentAttemptPinsFilesAndOrdering(t *testing.T) {
	_, j, _, _ := bootJournalFixture(t)
	if j.record(context.Background(), bootStep{Step: "start-intent", ObservedAt: time.Now().UTC()}) == nil {
		t.Fatal("skipped stage accepted")
	}
	if err := j.gate.close(); err != nil {
		t.Fatal(err)
	}
	if j.record(context.Background(), bootStep{Step: "load-intent", ObservedAt: time.Now().UTC()}) == nil {
		t.Fatal("lost automation gate retained journal authority")
	}
	raw, err := j.child.ReadFile(bootStepName(0))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, j.raw[0]) {
		t.Fatal("intent bytes drift")
	}
	if err := j.child.Rename(bootStepName(0), "saved"); err != nil {
		t.Fatal(err)
	}
	if err := j.child.WriteFile(bootStepName(0), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if j.revalidate() == nil {
		t.Fatal("same bytes replacement revived journal")
	}
}

func TestBootJournalRefusesFenceAndMissingGateWithoutCreatingAttempt(t *testing.T) {
	for _, fault := range []string{"gate", "fence", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			root, config := bootFilesFixture(t)
			layout, err := hostlayout.New(config.StackDirectory, config.DataMount)
			if err != nil {
				t.Fatal(err)
			}
			files, err := host.RenderEngine(layout)
			if err != nil {
				t.Fatal(err)
			}
			gate, err := listenAutomationGate(context.Background(), automationGateTestAddress(t))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = gate.close() }()
			ctx := context.Background()
			switch fault {
			case "gate":
				_ = gate.close()
			case "fence":
				if err := root.Mkdir(maintenanceDirectory, 0700); err != nil {
					t.Fatal(err)
				}
				if err := root.WriteFile("maintenance/intent", []byte("x"), 0600); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if journal, err := newBootJournal(ctx, gate, root, priorBootID, strings.Repeat("a", 64), files); err == nil || journal != nil {
				t.Fatal("invalid boot attempted")
			}
			if _, err := root.Lstat(bootRunsDirectory); !os.IsNotExist(err) {
				t.Fatal("refusal created boot journal")
			}
		})
	}
}

func TestBootJournalRecordsObservedOutcomeAfterGateLoss(t *testing.T) {
	_, j, _, _ := bootJournalFixture(t)
	if err := j.record(context.Background(), bootStep{Step: "load-intent", Manager: ":1.42", ObservedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := j.gate.close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := j.recordOutcome(ctx, bootStep{Step: "load-containerd", Manager: ":1.42", ObservedAt: time.Now().UTC()}); err != nil {
		t.Fatal("lost gate erased observed outcome", err)
	}
	if j.next != 3 || j.revalidate() != nil {
		t.Fatal("late outcome not durable")
	}
	if err := j.record(context.Background(), bootStep{Step: "load-engine", ObservedAt: time.Now().UTC()}); err == nil {
		t.Fatal("lost gate admitted another effect")
	}
}
