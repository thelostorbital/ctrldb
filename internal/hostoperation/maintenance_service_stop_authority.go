// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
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
		(a.index == 1 && a.previous.RecheckStopped(ctx) != nil) || s.recheckPITRStopBoundary(ctx) != nil || s.revalidate(ctx) != nil || s.engine.Revalidate(ctx) != nil {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// PBM's signal needs a current provider check. MongoDB's follows PBM's
	// clean exit, after the owner, paused-PITR, engine and PBM-stopped checks
	// above, within the capability's expiry (a.until), which also bounds the
	// clean-exit waits (owner decision 2026-12-22, after live attempts 176 and
	// 177 ran out of the one-minute check before signalling).
	now := time.Now().UTC()
	_, signalErr := s.serviceSignalDeadline(now)
	until, err := s.serviceExitDeadline(now)
	if (a.index == 0 && signalErr != nil) || err != nil || ctx.Err() != nil || !s.serviceStopAttempted || s.serviceStopFiles[a.index][0] != nil || a.until.After(until) {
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
// without a second owner read (about 9 s on a real host, live attempt 176) or
// a MongoDB read. The full paused-PITR and owner check precedes EACH signal.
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
	until, err := s.serviceExitDeadline(time.Now().UTC())
	if err != nil || ctx.Err() != nil || a.until.After(until) || !time.Now().UTC().Before(a.until) || s.serviceStopFiles[a.index][0] == nil {
		return ErrMaintenanceRequest
	}
	var record maintenanceServiceStopIntentRecord
	if !decodeAutomationRecord(s.serviceStopFiles[a.index][0].data, &record) || record.Intent != intent {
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
	record := maintenanceServiceStopSignalRecord{"HostMaintenanceServiceStopSignalV1", s.intent.OperationID, maintenanceDigest(files[0].data), receipt, time.Now().UTC()}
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
	record := maintenanceServiceStoppedRecord{"HostMaintenanceServiceStoppedV1", s.intent.OperationID, maintenanceDigest(files[1].data), receipt, time.Now().UTC()}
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
