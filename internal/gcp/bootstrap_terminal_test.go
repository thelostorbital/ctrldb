// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func terminalProviderFixture(t *testing.T) (*BootstrapTerminalPort, string, control.BootstrapLockHandleV2, *time.Time) {
	t.Helper()
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	clock := func() time.Time { return now }
	read, sdk := testReadClient(t, "terminal", 5*time.Second)
	read.clock = clock
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "compute_operations_list", "[]", 0)
	scriptResponse(t, sdk, "run_jobs_executions_list", "[]", 0)
	state := control.NewMemoryControlStoreWithClock(clock)
	locks, err := control.NewEnvironmentLockStore(state, envelope.Environment)
	if err != nil {
		t.Fatal(err)
	}
	holder := control.BootstrapHolderV1{
		Account: storageTestAccount, WorkstationID: "ws-33333333333333333333333333333333",
		Hostname: "worker.example.invalid", PID: 4242, SessionID: "11111111111111111111111111111111",
	}
	record, err := control.NewHeldLockRecordV2(envelope, holder, "22222222222222222222222222222222", now, plan.Binding().ValidUntil, "v0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	lock, err := locks.CreateHeld(context.Background(), record)
	if err != nil {
		t.Fatal(err)
	}
	port, err := NewBootstrapTerminalPort(BootstrapTerminalOptions{
		Envelope: envelope, Configuration: validHarnessConfiguration(t), Read: read,
		AuditStore: control.NewMemoryAuditStoreWithClock(clock), ControlStore: state, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return port, sdk, lock, &now
}

func TestBootstrapTerminalProviderObservesControlStateWithoutReplay(t *testing.T) {
	port, _, lock, now := terminalProviderFixture(t)
	envelope := port.options.Envelope
	expected := intentExpectedObservations(t, envelope, "k4-seed-control")
	revision, _, _, observed, err := port.ObserveIntent(context.Background(), "k4-seed-control", expected)
	if err != nil || revision == "" || len(observed) != 3 {
		t.Fatalf("seed observation: %v", err)
	}
	for _, resource := range observed {
		if resource.ObservationClass != control.ObservationAbsent {
			t.Fatal("seed not absent")
		}
	}
	if err := port.Document(context.Background(), envelope, lock); err == nil {
		t.Fatal("missing seeds documented")
	}
	if _, err := control.SeedControlStoreV2(context.Background(), port.options.ControlStore, envelope, *now); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := port.ObserveIntent(context.Background(), "k4-seed-control", expected); err == nil {
		t.Fatal("seed replay accepted")
	}
	if err := port.Document(context.Background(), envelope, lock); err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"k5-lock-continuity", "terminal-lock-release"} {
		expected = intentExpectedObservations(t, envelope, step)
		_, _, _, observed, err = port.ObserveIntent(context.Background(), step, expected)
		if err != nil || len(observed) != 1 || observed[0].ObservationClass != control.ObservationPartial {
			t.Fatalf("held observation: %v", err)
		}
	}
	if err := port.Finalize(context.Background(), envelope, lock, control.RecordRefV1{}); err == nil {
		t.Fatal("held lock finalized")
	}
	*now = now.Add(30 * time.Minute)
	if err := port.Document(context.Background(), envelope, lock); err == nil {
		t.Fatal("expired held lock accepted")
	}
}

func TestBootstrapTerminalProviderRejectsRetargetingBeforeReads(t *testing.T) {
	port, sdk, lock, _ := terminalProviderFixture(t)
	envelope := port.options.Envelope
	for _, step := range []string{"unknown", "t1-network", "k5-lock-continuity"} {
		expected := intentExpectedObservations(t, envelope, "k5-lock-continuity")
		expected[0].Project = "foreign-project"
		if _, _, _, _, err := port.ObserveIntent(context.Background(), step, expected); err == nil {
			t.Fatal("foreign observation accepted")
		}
	}
	if len(commandLog(t, sdk)) != 0 {
		t.Fatal("invalid intent reached SDK")
	}
	envelope.Project = "foreign-project"
	if err := port.Document(context.Background(), envelope, lock); err == nil {
		t.Fatal("modified envelope accepted")
	}
	if _, err := port.ExecuteClaimedStep(context.Background(), control.VerifiedPhaseClaim{}); err == nil {
		t.Fatal("terminal dispatched mutation")
	}
	if _, _, err := port.ExecuteT8(context.Background(), control.VerifiedPhaseClaim{}); err == nil {
		t.Fatal("terminal bypassed T8")
	}
}

func TestBootstrapTerminalProviderUsesActualReadObserver(t *testing.T) {
	port, sdk, _, _ := terminalProviderFixture(t)
	quiet, err := port.ProviderQuiescent(context.Background())
	if err != nil || !quiet {
		t.Fatalf("quiescence: %v", err)
	}
	scriptResponse(t, sdk, "compute_operations_list", `[{"id":"123","status":"PENDING"}]`, 0)
	quiet, err = port.ProviderQuiescent(context.Background())
	if err != nil || quiet {
		t.Fatalf("active operation ignored: %v", err)
	}
	scriptResponse(t, sdk, "compute_operations_list", "", 1)
	if quiet, err := port.ProviderQuiescent(context.Background()); err == nil || quiet {
		t.Fatal("denial treated as quiescence")
	}
}

func TestTerminalAdmissionRejectsInvalidEnvelopeSeal(t *testing.T) {
	for _, fault := range []string{"missing seal", "wrong seal", "changed seal time"} {
		t.Run(fault, func(t *testing.T) {
			port, sdk, _, _ := terminalProviderFixture(t)
			options := port.options
			switch fault {
			case "missing seal":
				options.Envelope.EnvelopeSHA256 = ""
			case "wrong seal":
				options.Envelope.EnvelopeSHA256 = hexRepeat("f")
			case "changed seal time":
				options.Envelope.SealedAt = options.Envelope.SealedAt.Add(time.Second)
			}
			if _, err := NewBootstrapTerminalPort(options); err == nil {
				t.Fatal("modified terminal envelope admitted")
			}
			if len(commandLog(t, sdk)) != 0 {
				t.Fatal("invalid admission reached SDK")
			}
		})
	}
}

func TestTerminalAdmissionDetachesEnvelope(t *testing.T) {
	originalPort, _, _, _ := terminalProviderFixture(t)
	options := originalPort.options
	original, err := json.Marshal(options.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	port, err := NewBootstrapTerminalPort(options)
	if err != nil {
		t.Fatal(err)
	}
	options.Envelope.Plan[0] = 33
	options.Envelope.FirstJournalEntry[0] = 33
	options.Envelope.ExpectedObservations[0].Name = "foreign-resource"
	retained, err := json.Marshal(port.options.Envelope)
	if err != nil || !bytes.Equal(original, retained) {
		t.Fatal("caller changed terminal envelope", err)
	}
}
