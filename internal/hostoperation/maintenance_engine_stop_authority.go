// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type maintenanceEngineStopAuthority struct {
	mu                  sync.Mutex
	session             *maintenanceSession
	until               time.Time
	intent              *maintenanceEngineStopIntentRecord
	beforeAttempted     bool
	unitAttempted       [2]bool
	queueAttempted      [2]bool
	completionAttempted [2]bool
}

// Caller holds a.mu, never s.mu. Docker reads are available only before the
// first acknowledged native stop. The native primitive independently verifies
// both systemd invocations around callbacks and every subsequent StopUnit.
// With owner, the live owner is read and the host inspected again: before the
// engine stop and before each unit stop. The callbacks that follow those at
// once recheck local custody only.
func (a *maintenanceEngineStopAuthority) revalidate(ctx context.Context, services, owner bool) error {
	s := a.session
	if s == nil || ctx == nil || ctx.Err() != nil || s.native == nil || s.engine == nil {
		return ErrMaintenanceRequest
	}
	if (owner && s.revalidate(ctx) != nil) || (!owner && s.revalidateLocal(ctx) != nil) {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	until, err := s.engineStopDeadline(walltime.Now())
	admitted := s.engineStopAttempted && !a.until.After(until) && walltime.Now().Before(a.until)
	s.mu.Unlock()
	if err != nil || !admitted {
		return ErrMaintenanceRequest
	}
	if services && (s.serviceStops[0].RecheckStopped(ctx) != nil || s.serviceStops[1].RecheckStopped(ctx) != nil) {
		return ErrMaintenanceRequest
	}
	if ctx.Err() != nil || !walltime.Now().Before(a.until) {
		return ErrMaintenanceRequest
	}
	return nil
}

func (a *maintenanceEngineStopAuthority) BeforeStop(ctx context.Context, digest, manager string, units []string) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.beforeAttempted {
		return ErrMaintenanceRequest
	}
	a.beforeAttempted = true
	if a.revalidate(ctx, true, true) != nil {
		return ErrMaintenanceRequest
	}
	s := a.session
	s.mu.Lock()
	defer s.mu.Unlock()
	order := s.engineStopUnits()
	if s.engineStopIntentFile != nil || digest != s.engineFiles.SHA256() || !slices.Equal(units, order[:]) || ctx.Err() != nil {
		return ErrMaintenanceRequest
	}
	r := maintenanceEngineStopIntentRecord{"HostMaintenanceEngineStopIntentV1", s.intent.OperationID, s.request.SHA256(), maintenanceDigest(s.providerBoundaryFile.data), [2]string{maintenanceDigest(s.serviceStopFiles[0][2].data), maintenanceDigest(s.serviceStopFiles[1][2].data)}, digest, manager, order, a.until, walltime.Now()}
	if !s.validEngineStopIntent(r) {
		return ErrMaintenanceRequest
	}
	file, err := s.writeMaintenanceStageFile(maintenanceEngineStopIntentName, r)
	if err != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	s.engineStopIntentFile = file
	if s.checkJournal() != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	a.intent = &r
	return nil
}

func (a *maintenanceEngineStopAuthority) BeforeStopUnit(ctx context.Context, unit string, pid uint32, invocation string) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.intent == nil {
		return ErrMaintenanceRequest
	}
	index := slices.Index(a.intent.Units[:], unit)
	if index < 0 || a.unitAttempted[index] {
		return ErrMaintenanceRequest
	}
	a.unitAttempted[index] = true
	if a.revalidate(ctx, index == 0, true) != nil {
		return ErrMaintenanceRequest
	}
	s := a.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engineStopFiles[index][0] != nil || ctx.Err() != nil {
		return ErrMaintenanceRequest
	}
	previous := maintenanceDigest(s.engineStopIntentFile.data)
	if index == 1 {
		if s.engineStopFiles[0][2] == nil {
			return ErrMaintenanceRequest
		}
		previous = maintenanceDigest(s.engineStopFiles[0][2].data)
	}
	r := maintenanceEngineStopUnitRecord{"HostMaintenanceEngineStopUnitIntentV1", s.intent.OperationID, maintenanceDigest(s.engineStopIntentFile.data), previous, unit, pid, invocation, walltime.Now()}
	if !s.validEngineStopUnit(index, r, *a.intent) {
		return ErrMaintenanceRequest
	}
	file, err := s.writeMaintenanceStageFile(maintenanceEngineStopNames[index][0], r)
	if err != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	s.engineStopFiles[index][0] = file
	if s.checkJournal() != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	return nil
}

func (a *maintenanceEngineStopAuthority) RevalidateStop(ctx context.Context) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.intent == nil || a.session == nil {
		return ErrMaintenanceRequest
	}
	s := a.session
	s.mu.Lock()
	queued := s.engineStopFiles[0][1] != nil
	for _, files := range s.engineStopFiles {
		if files[1] == nil {
			continue
		}
		var completed maintenanceEngineStopOutcomeRecord
		if files[2] == nil || !decodeAutomationRecord(files[2].data, &completed) || completed.Receipt.Result != "done" || !completed.Receipt.StoppedVerified {
			s.mu.Unlock()
			return ErrMaintenanceRequest
		}
	}
	s.mu.Unlock()
	return a.revalidate(ctx, !queued, false)
}

func (a *maintenanceEngineStopAuthority) RecordStopQueued(ctx context.Context, receipt hostsystemd.StopReceipt) error {
	return a.record(ctx, receipt, false)
}
func (a *maintenanceEngineStopAuthority) RecordStopCompleted(ctx context.Context, receipt hostsystemd.StopReceipt) error {
	return a.record(ctx, receipt, true)
}

// Acknowledged outcomes remain recordable after loss of live ownership. This
// append-only path cannot issue another native effect or clear the fence.
func (a *maintenanceEngineStopAuthority) record(ctx context.Context, receipt hostsystemd.StopReceipt, completed bool) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.intent == nil || a.session == nil {
		return ErrMaintenanceRequest
	}
	index := slices.Index(a.intent.Units[:], receipt.Unit)
	if index < 0 {
		return ErrMaintenanceRequest
	}
	stage, schema := 1, "HostMaintenanceEngineStopQueuedV1"
	attempted := &a.queueAttempted[index]
	if completed {
		stage, schema = 2, "HostMaintenanceEngineStopCompletedV1"
		attempted = &a.completionAttempted[index]
	}
	if *attempted {
		return ErrMaintenanceRequest
	}
	*attempted = true
	if ctx == nil || ctx.Err() != nil {
		return ErrMaintenanceRequest
	}
	s := a.session
	s.mu.Lock()
	defer s.mu.Unlock()
	files := &s.engineStopFiles[index]
	if files[stage-1] == nil || files[stage] != nil || s.checkJournal() != nil {
		return ErrMaintenanceRequest
	}
	r := maintenanceEngineStopOutcomeRecord{schema, s.intent.OperationID, maintenanceDigest(files[stage-1].data), receipt, walltime.Now()}
	if completed {
		var queued maintenanceEngineStopOutcomeRecord
		if !decodeAutomationRecord(files[1].data, &queued) || !validEngineStopCompleted(r, queued, maintenanceDigest(files[1].data)) {
			return ErrMaintenanceRequest
		}
	} else {
		var unit maintenanceEngineStopUnitRecord
		if !decodeAutomationRecord(files[0].data, &unit) || !validEngineStopQueued(r, unit, *a.intent, maintenanceDigest(files[0].data)) {
			return ErrMaintenanceRequest
		}
	}
	file, err := s.writeMaintenanceStageFile(maintenanceEngineStopNames[index][stage], r)
	if err != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	files[stage] = file
	if s.checkJournal() != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	if index == 0 && !completed {
		for _, client := range s.serviceStopClients {
			client.Close()
		}
	}
	return nil
}

var _ hostsystemd.StopAuthority = (*maintenanceEngineStopAuthority)(nil)
