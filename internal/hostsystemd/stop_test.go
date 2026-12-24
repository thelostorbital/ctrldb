// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

type stopJournal struct {
	bus             *fakeBus
	before          int
	units           []string
	queued          []StopReceipt
	completed       []StopReceipt
	refuse, revoked bool
	revokeAfterOne  bool
	refuseQueue     bool
	cancel          context.CancelFunc
}

func (j *stopJournal) BeforeStop(_ context.Context, digest, manager string, units []string) error {
	j.before++
	f := j.bus.definitions.files
	if j.refuse || digest != f.SHA256() || manager != j.bus.owner || !slices.Equal(units, []string{f.UnitName(), f.ContainerdUnitName()}) {
		return errors.New("stop not authorized")
	}
	return nil
}
func (j *stopJournal) BeforeStopUnit(_ context.Context, unit string, pid uint32, invocation string) error {
	if j.refuse || len(j.units) > 1 || unit != []string{j.bus.definitions.files.UnitName(), j.bus.definitions.files.ContainerdUnitName()}[len(j.units)] || pid <= 1 || invocation == "" {
		return errors.New("unit not authorized")
	}
	j.units = append(j.units, unit)
	j.bus.mu.Lock()
	j.bus.startup.permittedStop = unit
	j.bus.mu.Unlock()
	return nil
}
func (j *stopJournal) RevalidateStop(ctx context.Context) error {
	if j.revoked {
		return errors.New("owner lost")
	}
	return ctx.Err()
}

// The host compares each saved receipt with the live one using ==.
func stopReceiptSurvivesSaving(r StopReceipt) bool {
	var saved StopReceipt
	raw, err := json.Marshal(r)
	return err == nil && json.Unmarshal(raw, &saved) == nil && saved == r
}

func (j *stopJournal) RecordStopQueued(_ context.Context, r StopReceipt) error {
	if !stopReceiptSurvivesSaving(r) {
		return errors.New("queued receipt differs from its saved copy")
	}
	j.queued = append(j.queued, r)
	if j.refuseQueue {
		return errors.New("journal write failed")
	}
	if j.cancel != nil {
		j.cancel()
	}
	return nil
}
func (j *stopJournal) RecordStopCompleted(_ context.Context, r StopReceipt) error {
	if !stopReceiptSurvivesSaving(r) {
		return errors.New("completed receipt differs from its saved copy")
	}
	j.completed = append(j.completed, r)
	if j.revokeAfterOne {
		j.revoked = true
	}
	return nil
}

func observedStopFixture(t *testing.T) (*ObservedEngine, *fakeBus, *stopJournal) {
	t.Helper()
	running, bus, _ := enableFixture(t)
	t.Cleanup(running.Close)
	client := openFixture(t, bus)
	observed, err := client.inspectRunningEngine(context.Background(), running.loaded.files, running.loaded.directory, &processProof{}, func(context.Context, uint32, string, []string, string) (processObservation, error) {
		return &processProof{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(observed.Close)
	bus.mu.Lock()
	bus.startup.matches = 0
	bus.startup.subscribed = false
	bus.calls = nil
	bus.mu.Unlock()
	return observed, bus, &stopJournal{bus: bus}
}

func TestObservedEngineStopsExactServicesOnceInReverseOrder(t *testing.T) {
	observed, bus, journal := observedStopFixture(t)
	receipts, err := observed.StopUnits(context.Background(), journal)
	if err != nil || len(receipts) != 2 || len(journal.queued) != 2 || len(journal.completed) != 2 || journal.before != 1 || !slices.Equal(journal.units, []string{observed.files.UnitName(), observed.files.ContainerdUnitName()}) {
		bus.mu.Lock()
		calls := slices.Clone(bus.calls)
		bus.mu.Unlock()
		t.Fatal("exact stop failed", err, calls, journal.before, journal.units)
	}
	for i, r := range receipts {
		if r.Schema != "HostUnitStopV1" || r.EngineSHA256 != observed.files.SHA256() || r.Unit != journal.units[i] || r.OriginalPID <= 1 || r.OriginalInvocation == "" || r.JobID == 0 || r.Result != "done" || !r.StoppedVerified || journal.queued[i].Result != "" || journal.queued[i].StoppedVerified || journal.completed[i] != r {
			t.Fatal("unbound stop receipt")
		}
	}
	if _, err := observed.StopUnits(context.Background(), journal); err == nil || observed.Revalidate(context.Background()) == nil {
		t.Fatal("consumed stop handle revived")
	}
	bus.mu.Lock()
	defer bus.mu.Unlock()
	if len(bus.startup.running) != 0 || !slices.Equal(bus.startup.stops, journal.units) {
		t.Fatal("wrong unit effects")
	}
	for _, call := range bus.calls {
		if slices.Contains([]string{"StartUnit", "EnableUnitFiles", "DisableUnitFiles", "Reload", "RestartUnit", "KillUnit"}, call) {
			t.Fatal("unrelated manager effect", call)
		}
	}
}

// A manager reload (package updates run one) clears the per-command status of
// a running unit but not its main process.
func TestObservedEngineSurvivesManagerReload(t *testing.T) {
	for fault, want := range map[string]bool{"manager reloaded": true, "partial status": false} {
		observed, bus, journal := observedStopFixture(t)
		bus.mu.Lock()
		bus.startup.fault = fault
		bus.mu.Unlock()
		receipts, err := observed.StopUnits(context.Background(), journal)
		if (err == nil) != want || want && len(receipts) != 2 {
			t.Fatal("wrong decision after a manager reload", fault, err)
		}
	}
}

// systemd reports the last main process of a stopped unit while another loaded
// unit refers to it, and zero once the unit is unloaded. Both are clean stops.
func TestObservedEngineStopAcceptsUnloadedUnits(t *testing.T) {
	observed, bus, journal := observedStopFixture(t)
	bus.mu.Lock()
	bus.startup.fault = "unloaded after stop"
	bus.mu.Unlock()
	if receipts, err := observed.StopUnits(context.Background(), journal); err != nil || len(receipts) != 2 {
		t.Fatal("clean stop refused", err)
	}
}

func TestObservedEngineStopFailuresPreservePartialOutcomes(t *testing.T) {
	for _, fault := range []string{"refused", "lost reply", "bad path", "queue record lost", "failed job", "forged signal", "missing signal", "still active", "wrong stopped command", "foreign last process", "main process after stop", "revoked after first", "canceled after queued", "invocation drift"} {
		t.Run(fault, func(t *testing.T) {
			observed, bus, journal := observedStopFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			bus.mu.Lock()
			switch fault {
			case "refused":
				journal.refuse = true
			case "lost reply":
				bus.startup.fault = "lost stop reply"
			case "bad path":
				bus.startup.fault = "bad stop path"
			case "queue record lost":
				journal.refuseQueue = true
			case "failed job":
				bus.startup.fault = "failed stop job"
			case "forged signal":
				bus.startup.fault = "forged stop signal"
			case "missing signal":
				bus.startup.fault = "missing stop signal"
			case "still active":
				bus.startup.fault = "active after stop"
			case "wrong stopped command", "foreign last process", "main process after stop":
				bus.startup.fault = fault
			case "revoked after first":
				journal.revokeAfterOne = true
			case "canceled after queued":
				ctx, journal.cancel = context.WithCancel(ctx)
			case "invocation drift":
				bus.startup.running[observed.files.UnitName()]++
			}
			bus.mu.Unlock()
			receipts, err := observed.StopUnits(ctx, journal)
			if err == nil || receipts != nil || observed.Revalidate(context.Background()) == nil {
				t.Fatal("invalid stop accepted or revived", err)
			}
			bus.mu.Lock()
			stops := slices.Clone(bus.startup.stops)
			bus.mu.Unlock()
			if fault == "refused" || fault == "invocation drift" {
				if len(stops) != 0 || len(journal.queued) != 0 || len(journal.completed) != 0 {
					t.Fatal("preflight failure changed units")
				}
			} else if len(stops) != 1 {
				t.Fatal("ambiguous first stop retried or second dispatched", stops)
			}
			if fault == "revoked after first" && (len(journal.queued) != 1 || len(journal.completed) != 1 || !journal.completed[0].StoppedVerified) {
				t.Fatal("successful first stop was not retained")
			}
			if fault == "failed job" && (len(journal.completed) != 1 || journal.completed[0].Result != "failed" || journal.completed[0].StoppedVerified) {
				t.Fatal("failed job outcome erased")
			}
			if slices.Contains([]string{"still active", "wrong stopped command", "foreign last process", "main process after stop"}, fault) && (len(journal.completed) != 1 || journal.completed[0].Result != "done" || journal.completed[0].StoppedVerified) {
				t.Fatal("unverified done outcome adopted")
			}
			if fault == "lost reply" && (len(journal.queued) != 0 || len(journal.completed) != 0 || len(journal.units) != 1) {
				t.Fatal("ambiguous reply fabricated a receipt")
			}
			if fault == "queue record lost" && (len(journal.queued) != 1 || len(journal.completed) != 0) {
				t.Fatal("failed journal permitted another effect")
			}
		})
	}
}

// A real maintenance authority rechecks the engine through retained Docker
// capabilities. These callbacks deliberately use the public engine methods;
// mocks that only check a boolean would miss recursive-lock deadlocks.
type reentrantStopJournal struct {
	*stopJournal
	engine   *ObservedEngine
	fault    string
	rechecks int
}

func (j *reentrantStopJournal) BeforeStop(ctx context.Context, digest, manager string, units []string) error {
	if err := j.engine.Revalidate(ctx); err != nil {
		return err
	}
	j.rechecks++
	if err := j.stopJournal.BeforeStop(ctx, digest, manager, units); err != nil {
		return err
	}
	if j.fault == "close before admission" {
		j.engine.Close()
	}
	return nil
}

func (j *reentrantStopJournal) BeforeStopUnit(ctx context.Context, unit string, pid uint32, invocation string) error {
	if len(j.units) == 0 {
		if err := j.engine.Revalidate(ctx); err != nil {
			return err
		}
		j.rechecks++
	}
	if err := j.stopJournal.BeforeStopUnit(ctx, unit, pid, invocation); err != nil {
		return err
	}
	switch j.fault {
	case "close before unit":
		j.engine.Close()
	case "drift before unit":
		j.bus.mu.Lock()
		j.bus.startup.running[unit]++
		j.bus.mu.Unlock()
	}
	return nil
}

func (j *reentrantStopJournal) RecordStopCompleted(ctx context.Context, receipt StopReceipt) error {
	if err := j.stopJournal.RecordStopCompleted(ctx, receipt); err != nil {
		return err
	}
	if j.fault == "close after first outcome" {
		j.engine.Close()
	}
	return nil
}

func TestObservedEngineStopCallbacksCanRevalidateWithoutRetainingCustody(t *testing.T) {
	for _, fault := range []string{"", "close before admission", "close before unit", "drift before unit", "close after first outcome"} {
		t.Run(fault, func(t *testing.T) {
			engine, bus, original := observedStopFixture(t)
			journal := &reentrantStopJournal{stopJournal: original, engine: engine, fault: fault}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			receipts, err := engine.StopUnits(ctx, journal)
			if (err != nil) != (fault != "") {
				t.Fatal("callback custody decision", err)
			}
			expected := 0
			switch fault {
			case "":
				expected = 2
				if journal.rechecks != 2 || len(receipts) != 2 {
					t.Fatal("missing fresh callback checks")
				}
			case "close after first outcome":
				expected = 1
				if len(journal.completed) != 1 {
					t.Fatal("durable completed outcome missing")
				}
			}
			bus.mu.Lock()
			effects := len(bus.startup.stops)
			bus.mu.Unlock()
			if effects != expected {
				t.Fatal("provider effect after lost callback custody", effects)
			}
			if _, retryErr := engine.StopUnits(context.Background(), journal); retryErr == nil {
				t.Fatal("callback failure allowed retry")
			}
		})
	}
}
