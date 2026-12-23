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

// Index order here is MongoDB, PBM (the reverse of clean shutdown).
type maintenanceServiceResumeAuthority struct {
	mu                                              sync.Mutex
	session                                         *maintenanceResumeSession
	index                                           int
	until                                           time.Time
	client                                          *hostdocker.Client
	stopped                                         hostdocker.ServiceStoppedReceipt
	intent                                          *hostdocker.ServiceResumeIntent
	ack                                             *hostdocker.ServiceResumeReceipt
	beforeAttempted, ackAttempted, runningAttempted bool
}

func (s *maintenanceResumeSession) resumeServices(ctx context.Context) ([2]hostdocker.ServiceResumedReceipt, error) {
	fail := func() ([2]hostdocker.ServiceResumedReceipt, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return [2]hostdocker.ServiceResumedReceipt{}, ErrMaintenanceRequest
	}
	if s == nil || s.revalidate(ctx) != nil || s.engineRunning == nil || s.engineRunning.Revalidate(ctx) != nil {
		return fail()
	}
	s.mu.Lock()
	if s.servicesAttempted || s.journal == nil || len(s.journal.records) != 2 || s.bootJournal == nil || s.bootJournal.next != 11 {
		s.mu.Unlock()
		return fail()
	}
	s.servicesAttempted = true
	s.mu.Unlock()
	until := s.request.request.ValidUntil.Truncate(time.Second)
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	for index := range 2 {
		if s.revalidate(ctx) != nil || s.engineRunning.Revalidate(ctx) != nil {
			return fail()
		}
		var original maintenanceServiceStoppedRecord
		file := s.history.stopped.serviceStopFiles[1-index][2]
		if file == nil || !decodeAutomationRecord(file.data, &original) {
			return fail()
		}
		client, err := s.engineRunning.OpenEngine(ctx)
		if err != nil {
			return fail()
		}
		s.serviceClients[index] = client
		if client.VerifyConfiguration(ctx, s.expected.engine) != nil {
			return fail()
		}
		a := &maintenanceServiceResumeAuthority{session: s, index: index, until: until, client: client, stopped: original.Receipt}
		var resume hostdocker.ServiceResume
		if index == 0 {
			resume, err = client.PrepareMongoServiceResume(ctx, s.expected.services.mongoRecipe, original.Receipt, until, a)
		} else {
			resume, err = client.PreparePBMServiceResume(ctx, s.expected.services.pbmRecipe, original.Receipt, until, a)
		}
		if err != nil {
			return fail()
		}
		s.serviceResumes[index] = resume
		if _, err = resume.Start(ctx); err != nil {
			return fail()
		}
		result, err := resume.InspectRunning(ctx)
		if err != nil {
			return fail()
		}
		s.serviceReceipts[index] = result
	}
	if s.serviceResumes[0].RecheckRunning(ctx) != nil || s.serviceResumes[1].RecheckRunning(ctx) != nil ||
		s.revalidate(ctx) != nil || s.engineRunning.Revalidate(ctx) != nil || len(s.journal.records) != 8 {
		return fail()
	}
	// Process evidence only. TLS, primary readiness, paused PITR, restored
	// protection and final boot completion are still required.
	return s.serviceReceipts, nil
}

func (a *maintenanceServiceResumeAuthority) check(ctx context.Context) error {
	if a == nil || a.session == nil || a.index < 0 || a.index > 1 || a.client == nil ||
		ctx == nil || ctx.Err() != nil || !time.Now().Before(a.until) {
		return ErrMaintenanceRequest
	}
	s := a.session
	if !s.servicesAttempted || s.serviceClients[a.index] != a.client ||
		s.engineRunning == nil || s.revalidate(ctx) != nil || s.engineRunning.Revalidate(ctx) != nil ||
		a.until.After(s.request.request.ValidUntil) || s.journal == nil || !s.serviceResumeBootStage(walltime.Now()) {
		return ErrMaintenanceRequest
	}
	var original maintenanceServiceStoppedRecord
	file := s.history.stopped.serviceStopFiles[1-a.index][2]
	if file == nil || !decodeAutomationRecord(file.data, &original) || original.Receipt != a.stopped {
		return ErrMaintenanceRequest
	}
	if a.index == 1 && s.serviceResumes[0].RecheckRunning(ctx) != nil {
		return ErrMaintenanceRequest
	}
	return nil
}

func (a *maintenanceServiceResumeAuthority) BeforeServiceResume(ctx context.Context, intent hostdocker.ServiceResumeIntent) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.beforeAttempted {
		return ErrMaintenanceRequest
	}
	a.beforeAttempted = true
	if a.check(ctx) != nil || intent.Schema != "HostServiceResumeIntentV1" || intent.Stopped != a.stopped ||
		intent.ExpiresAt != a.until || intent.DaemonPID <= 1 || intent.DaemonPID != a.client.PeerPID() ||
		!maintenanceEngineTime(intent.ObservedAt) || intent.ObservedAt.Before(a.stopped.ObservedAt) ||
		!intent.ObservedAt.Before(intent.ExpiresAt) || len(a.session.journal.records) != 2+3*a.index {
		return ErrMaintenanceRequest
	}
	if a.session.journal.append(ctx, maintenanceResumeSteps[2+3*a.index], intent, walltime.Now()) != nil {
		return ErrMaintenanceRequest
	}
	copy := intent
	a.intent = &copy
	return nil
}

func (a *maintenanceServiceResumeAuthority) RevalidateServiceResume(ctx context.Context, intent hostdocker.ServiceResumeIntent) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.intent == nil || *a.intent != intent || a.check(ctx) != nil {
		return ErrMaintenanceRequest
	}
	var record maintenanceResumeRecord
	var persisted hostdocker.ServiceResumeIntent
	j := a.session.journal
	index := 2 + 3*a.index
	if len(j.records) <= index || !decodeAutomationRecord(j.records[index].data, &record) ||
		!decodeAutomationRecord(record.Payload, &persisted) || persisted != intent {
		return ErrMaintenanceRequest
	}
	return nil
}

// Acknowledgements are forensic records: cancellation or lost live ownership
// after the POST must not erase its outcome. No new effect is authorized here.
func (a *maintenanceServiceResumeAuthority) RecordServiceResume(ctx context.Context, receipt hostdocker.ServiceResumeReceipt) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ackAttempted {
		return ErrMaintenanceRequest
	}
	a.ackAttempted = true
	if a.session == nil || a.intent == nil || !validMaintenanceResumeAck(receipt, *a.intent) ||
		a.index < 0 || a.index > 1 || a.session.journal == nil ||
		len(a.session.journal.records) != 3+3*a.index {
		return ErrMaintenanceRequest
	}
	var record maintenanceResumeRecord
	var persisted hostdocker.ServiceResumeIntent
	if !decodeAutomationRecord(a.session.journal.records[2+3*a.index].data, &record) ||
		!decodeAutomationRecord(record.Payload, &persisted) || persisted != *a.intent {
		return ErrMaintenanceRequest
	}
	if a.session.journal.append(ctx, maintenanceResumeSteps[3+3*a.index], receipt, walltime.Now()) != nil {
		return ErrMaintenanceRequest
	}
	copy := receipt
	a.ack = &copy
	return nil
}

func validMaintenanceResumeAck(r hostdocker.ServiceResumeReceipt, intent hostdocker.ServiceResumeIntent) bool {
	return r.Schema == "HostServiceResumeV1" && r.Intent == intent &&
		maintenanceEngineTime(r.AcknowledgedAt) && !r.AcknowledgedAt.Before(intent.ObservedAt)
}

func validMaintenanceResumed(r hostdocker.ServiceResumedReceipt, ack hostdocker.ServiceResumeReceipt) bool {
	old, running := ack.Intent.Stopped.Signal.Intent.Running, r.Running
	return r.Schema == "HostServiceResumedV1" && r.Start == ack &&
		running.Schema == old.Schema && running.Creation == old.Creation && running.ProviderCreatedAt.Equal(old.ProviderCreatedAt) &&
		running.PID > 0 && maintenanceEngineTime(running.ProviderStartedAt) && maintenanceEngineTime(running.ObservedAt) &&
		running.ProviderStartedAt.After(ack.Intent.Stopped.ProviderFinishedAt) &&
		!running.ProviderStartedAt.Before(ack.Intent.ObservedAt) && !running.ProviderStartedAt.After(ack.AcknowledgedAt) &&
		!running.ObservedAt.Before(ack.AcknowledgedAt) && running.ObservedAt.Before(ack.Intent.ExpiresAt)
}

func (a *maintenanceServiceResumeAuthority) RecordServiceResumed(ctx context.Context, receipt hostdocker.ServiceResumedReceipt) error {
	if a == nil {
		return ErrMaintenanceRequest
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runningAttempted {
		return ErrMaintenanceRequest
	}
	a.runningAttempted = true
	if a.ack == nil || !validMaintenanceResumed(receipt, *a.ack) || a.check(ctx) != nil ||
		len(a.session.journal.records) != 4+3*a.index {
		return ErrMaintenanceRequest
	}
	return a.session.journal.append(ctx, maintenanceResumeSteps[4+3*a.index], receipt, walltime.Now())
}

var _ hostdocker.ServiceResumeAuthority = (*maintenanceServiceResumeAuthority)(nil)
