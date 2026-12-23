// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type maintenanceServiceStopAuthority struct {
	mu                    sync.Mutex
	session               *maintenanceSession
	index                 int
	until                 time.Time
	previous              hostdocker.ServiceStop
	intent                *hostdocker.ServiceStopIntent
	beforeAttempted       bool
	signalRecordAttempted bool
	stopRecordAttempted   bool
}

func (a *maintenanceServiceStopAuthority) BeforeServiceStop(ctx context.Context, intent hostdocker.ServiceStopIntent) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.beforeAttempted {
		return ErrMaintenanceRequest
	}
	a.beforeAttempted = true
	s := a.session
	if s == nil || ctx == nil || ctx.Err() != nil || a.index < 0 || a.index > 1 || intent.ExpiresAt != a.until || s.engine == nil ||
		(a.index == 1 && a.previous.RecheckStopped(ctx) != nil) || s.recheckPITRStopBoundary(ctx) != nil || s.engine.Revalidate(ctx) != nil {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The provider check admitted the stop command (admitServiceStop). Each
	// signal follows the checks above, which end with a new owner read and host
	// inspection, within the capability's expiry (a.until).
	now := walltime.Now()
	until, err := s.serviceExitDeadline(now)
	if err != nil || ctx.Err() != nil || !s.serviceStopAttempted || s.serviceStopFiles[a.index][0] != nil || a.until.After(until) {
		return ErrMaintenanceRequest
	}
	record := maintenanceServiceStopIntentRecord{"HostMaintenanceServiceStopIntentV1", s.intent.OperationID, s.request.SHA256(),
		maintenanceDigest(s.providerBoundaryFile.data), s.serviceStopPrevious(a.index), intent, now}
	if !s.validServiceStopIntent(a.index, record) {
		return ErrMaintenanceRequest
	}
	file, err := s.writeMaintenanceStageFile(maintenanceServiceStopNames[a.index][0], record)
	if err != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	s.serviceStopFiles[a.index][0] = file
	if s.checkJournal() != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	copy := intent
	a.intent = &copy
	return nil
}

// The docker gate calls this straight after BeforeServiceStop, which has just
// read the live owner; it rechecks native host, engine and journal custody
// without a second owner or MongoDB read. The full paused-PITR and owner check
// precedes EACH signal.
func (a *maintenanceServiceStopAuthority) RevalidateServiceStop(ctx context.Context, intent hostdocker.ServiceStopIntent) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.session
	if s == nil || ctx == nil || ctx.Err() != nil || a.intent == nil || *a.intent != intent || a.index < 0 || a.index > 1 || s.engine == nil ||
		(a.index == 1 && a.previous.RecheckStopped(ctx) != nil) || s.revalidateLocal(ctx) != nil || s.engine.Revalidate(ctx) != nil {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	until, err := s.serviceExitDeadline(walltime.Now())
	if err != nil || ctx.Err() != nil || a.until.After(until) || !walltime.Now().Before(a.until) || s.serviceStopFiles[a.index][0] == nil {
		return ErrMaintenanceRequest
	}
	var record maintenanceServiceStopIntentRecord
	if !decodeAutomationRecord(s.serviceStopFiles[a.index][0].data, &record) || record.Intent != intent {
		return ErrMaintenanceRequest
	}
	return nil
}

// RevalidateServiceStopped rechecks custody around a later read of a service
// whose clean exit is already durable. The permit to signal has been used by
// then, so its expiry does not matter: the engine stop runs after its own
// provider check, minutes later. The signed request must still be live.
func (a *maintenanceServiceStopAuthority) RevalidateServiceStopped(ctx context.Context, intent hostdocker.ServiceStopIntent) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.session
	if s == nil || ctx == nil || ctx.Err() != nil || a.intent == nil || *a.intent != intent || a.index < 0 || a.index > 1 || s.engine == nil ||
		s.revalidateLocal(ctx) != nil || s.engine.Revalidate(ctx) != nil {
		return ErrMaintenanceRequest
	}
	return a.stoppedEvidence(ctx, intent, walltime.Now())
}

// Caller holds a.mu.
func (a *maintenanceServiceStopAuthority) stoppedEvidence(ctx context.Context, intent hostdocker.ServiceStopIntent, now time.Time) error {
	s := a.session
	s.mu.Lock()
	defer s.mu.Unlock()
	var record maintenanceServiceStoppedRecord
	if !s.stopSessionCurrent(now) || ctx.Err() != nil || s.serviceStopFiles[a.index][2] == nil ||
		!decodeAutomationRecord(s.serviceStopFiles[a.index][2].data, &record) || record.Receipt.Signal.Intent != intent {
		return ErrMaintenanceRequest
	}
	return nil
}

// Outcome callbacks intentionally do not request new live authority: an effect
// that was already acknowledged must remain auditable even after cancellation.
// They can only append the exact preceding intent's result, once, and cannot
// authorize another signal or clear the operation fence.
func (a *maintenanceServiceStopAuthority) RecordServiceStopSignal(ctx context.Context, receipt hostdocker.ServiceStopSignalReceipt) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.signalRecordAttempted {
		return ErrMaintenanceRequest
	}
	a.signalRecordAttempted = true
	s := a.session
	if s == nil || ctx == nil || ctx.Err() != nil || a.intent == nil || receipt.Intent != *a.intent || a.index < 0 || a.index > 1 {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	files := &s.serviceStopFiles[a.index]
	if files[0] == nil || files[1] != nil || files[2] != nil || s.checkJournal() != nil {
		return ErrMaintenanceRequest
	}
	var intent maintenanceServiceStopIntentRecord
	if !decodeAutomationRecord(files[0].data, &intent) || intent.Intent != receipt.Intent {
		return ErrMaintenanceRequest
	}
	record := maintenanceServiceStopSignalRecord{"HostMaintenanceServiceStopSignalV1", s.intent.OperationID, maintenanceDigest(files[0].data), receipt, walltime.Now()}
	if !validMaintenanceServiceSignal(record, intent, maintenanceDigest(files[0].data)) {
		return ErrMaintenanceRequest
	}
	file, err := s.writeMaintenanceStageFile(maintenanceServiceStopNames[a.index][1], record)
	if err != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	files[1] = file
	if s.checkJournal() != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	return nil
}

func (a *maintenanceServiceStopAuthority) RecordServiceStopped(ctx context.Context, receipt hostdocker.ServiceStoppedReceipt) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopRecordAttempted {
		return ErrMaintenanceRequest
	}
	a.stopRecordAttempted = true
	s := a.session
	if s == nil || ctx == nil || ctx.Err() != nil || a.intent == nil || receipt.Signal.Intent != *a.intent || a.index < 0 || a.index > 1 {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	files := &s.serviceStopFiles[a.index]
	if files[1] == nil || files[2] != nil || s.checkJournal() != nil {
		return ErrMaintenanceRequest
	}
	var signal maintenanceServiceStopSignalRecord
	if !decodeAutomationRecord(files[1].data, &signal) || signal.Receipt != receipt.Signal {
		return ErrMaintenanceRequest
	}
	record := maintenanceServiceStoppedRecord{"HostMaintenanceServiceStoppedV1", s.intent.OperationID, maintenanceDigest(files[1].data), receipt, walltime.Now()}
	if !validMaintenanceServiceStopped(record, signal, maintenanceDigest(files[1].data)) {
		return ErrMaintenanceRequest
	}
	file, err := s.writeMaintenanceStageFile(maintenanceServiceStopNames[a.index][2], record)
	if err != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	files[2] = file
	if s.checkJournal() != nil {
		s.failed = true
		return ErrMaintenanceRequest
	}
	return nil
}

var _ hostdocker.ServiceStopAuthority = (*maintenanceServiceStopAuthority)(nil)
