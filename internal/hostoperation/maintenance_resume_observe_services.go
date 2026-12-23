// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type maintenanceResumedObservationAuthority struct {
	session *maintenanceResumeSession
	index   int
}

func (a *maintenanceResumedObservationAuthority) RevalidateResumedObservation(ctx context.Context, receipt hostdocker.ServiceResumedReceipt, until time.Time) error {
	if a == nil || a.session == nil || a.index < 0 || a.index > 1 {
		return ErrMaintenanceRequest
	}
	s := a.session
	if s.revalidateLocal(ctx) != nil || !s.servicesAttempted || s.engineRunning == nil ||
		s.engineRunning.Revalidate(ctx) != nil || s.serviceClients[a.index] == nil ||
		receipt != s.serviceReceipts[a.index] || receipt.Schema != "HostServiceResumedV1" ||
		receipt.Start.Intent.DaemonPID != s.serviceClients[a.index].PeerPID() ||
		until != s.request.request.ValidUntil.Truncate(time.Second) ||
		!time.Now().Before(until) || !s.serviceResumeBootStage(walltime.Now()) ||
		s.journal == nil || len(s.journal.records) < 8 {
		return ErrMaintenanceRequest
	}
	var record maintenanceResumeRecord
	var persisted hostdocker.ServiceResumedReceipt
	if !decodeAutomationRecord(s.journal.records[4+3*a.index].data, &record) ||
		!decodeAutomationRecord(record.Payload, &persisted) || persisted != receipt {
		return ErrMaintenanceRequest
	}
	return nil
}

// Its only caller, checkResumedServices, reads the live owner before and after.
// Reading it again around each of the two observations made one check cost
// eight owner reads, and completing the restart repeats the check about ten
// times inside a 30-second health reading.
func (s *maintenanceResumeSession) reobserveServices(ctx context.Context) error {
	if s == nil || s.revalidateLocal(ctx) != nil {
		return ErrMaintenanceRequest
	}
	until := s.request.request.ValidUntil.Truncate(time.Second)
	for index := range 2 {
		a := &maintenanceResumedObservationAuthority{session: s, index: index}
		if s.serviceResumes[index].ReobserveRunning(ctx, until, a) != nil {
			return ErrMaintenanceRequest
		}
	}
	return s.revalidateLocal(ctx)
}

var _ hostdocker.ServiceResumeObservationAuthority = (*maintenanceResumedObservationAuthority)(nil)
