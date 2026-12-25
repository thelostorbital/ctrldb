// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type MaintenanceEngineStopped struct {
	Schema        string                    `json:"schema"`
	OperationID   string                    `json:"operationId"`
	JournalSHA256 string                    `json:"journalSHA256"`
	Units         []hostsystemd.StopReceipt `json:"units"`
	ObservedAt    time.Time                 `json:"observedAt"`
}

// Caller holds s.mu. The engine stop follows its own fresh provider check,
// made by the controller after the services stopped (owner decision
// 2026-12-20, like each VM power change since 5 Dec); the host bounds it by
// the signed request, and every step rechecks that both services are still the
// exact stopped incarnations. The byte proof admitted the service stop and may
// expire during that provider check, which reads the recovery route again
// (owner decision 2026-12-23).
func (s *maintenanceSession) engineStopDeadline(now time.Time) (time.Time, error) {
	if !s.stopSessionCurrent(now) || s.engineFiles.SHA256() == "" {
		return time.Time{}, ErrMaintenanceRequest
	}
	for _, files := range s.serviceStopFiles {
		var stopped maintenanceServiceStoppedRecord
		if files[2] == nil || !decodeAutomationRecord(files[2].data, &stopped) {
			return time.Time{}, ErrMaintenanceRequest
		}
	}
	until := s.request.request.ValidUntil.Truncate(time.Second)
	if !now.Before(until) {
		return time.Time{}, ErrMaintenanceRequest
	}
	return until, nil
}

func (s *maintenanceSession) stopEngine(ctx context.Context) (MaintenanceEngineStopped, error) {
	fail := func() (MaintenanceEngineStopped, error) {
		if s != nil {
			s.mu.Lock()
			s.failed = true
			s.mu.Unlock()
		}
		return MaintenanceEngineStopped{}, ErrMaintenanceRequest
	}
	if s == nil || ctx == nil || ctx.Err() != nil || s.engine == nil || s.native == nil {
		return fail()
	}
	s.mu.Lock()
	until, err := s.engineStopDeadline(walltime.Now())
	if err != nil || s.engineStopAttempted || !s.serviceStopAttempted {
		s.mu.Unlock()
		return fail()
	}
	s.engineStopAttempted = true
	s.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	defer func() {
		for _, client := range s.serviceStopClients {
			client.Close()
		}
	}()
	// BeforeStop reads the live owner before the first unit stop; the whole
	// engine stop must answer inside its one-minute provider check, so the
	// checks around it read local custody only (live attempt 176).
	if s.revalidateLocal(ctx) != nil || s.serviceStops[0].RecheckStopped(ctx) != nil || s.serviceStops[1].RecheckStopped(ctx) != nil {
		return fail()
	}
	authority := &maintenanceEngineStopAuthority{session: s, until: until}
	units, err := s.engine.StopUnits(ctx, authority)
	if err != nil || len(units) != 2 || s.revalidateLocal(ctx) != nil || ctx.Err() != nil {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := walltime.Now()
	if _, err := s.engineStopDeadline(now); err != nil || s.engineStopFiles[1][2] == nil {
		s.failed = true
		return MaintenanceEngineStopped{}, ErrMaintenanceRequest
	}
	for index, receipt := range units {
		var completed maintenanceEngineStopOutcomeRecord
		if s.engineStopFiles[index][2] == nil || !decodeAutomationRecord(s.engineStopFiles[index][2].data, &completed) || completed.Receipt != receipt || !receipt.StoppedVerified || receipt.Result != "done" {
			s.failed = true
			return MaintenanceEngineStopped{}, ErrMaintenanceRequest
		}
	}
	return MaintenanceEngineStopped{"HostMaintenanceEngineStoppedV1", s.intent.OperationID, maintenanceDigest(s.engineStopFiles[1][2].data), units, now}, nil
}
