// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"time"
)

type maintenancePowerIO struct {
	prepare  func(context.Context) error
	before   func(context.Context, sdkInstancePowerIDTarget, instancePowerExpectation, string, time.Time) (instancePowerPrecondition, error)
	dispatch func(context.Context, sdkInstancePowerIDTarget) ([]byte, error)
	after    func(context.Context, instancePowerSubmission, instancePowerExpectation, string, time.Time) (instancePowerReadback, error)
}

// providerCurrent is deliberately separate from current: finish closes the host
// command protocol but does not release the continuous owner enclosing work.
// Only that still-live callback may progress to provider effects. Once it
// returns, duringOwnedOriginalVMMaintenanceSession consumes the entire session.
func (s *maintenanceControllerSession) providerCurrent() bool {
	if s == nil || s.failed || s.recoveryPhase != nil || !s.finished || s.ctx == nil || s.ctx.Err() != nil ||
		s.clock == nil || s.history == nil || s.journal == nil ||
		s.servicesStopped == nil || s.engineStopped == nil ||
		s.providerBoundary == nil || s.routeBytes == nil || s.sequence == 0 {
		return false
	}
	now := s.clock().UTC()
	ok := !now.Before(s.last) && now.Before(s.until) && now.Before(s.requestUntil) &&
		s.approval.ValidAt(now) && s.history.current(now) &&
		s.providerBoundary.ValidAt(now) && s.routeBytes.ValidAt(now) &&
		s.credentialEvidenceUnchanged() && maintenanceJournalUnchanged(s.journal)
	s.last = now
	return ok
}

// changePower performs one attempt, never a retry. Every rejection consumes the
// session. The response and observation are journaled even if cancellation or
// semantic validation prevents success. Provider RUNNING is not guest recovery
// and this method cannot clear the host fence or release ownership.
func (s *maintenanceControllerSession) changePower(action, requestID string, until time.Time, io maintenancePowerIO) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() error {
		s.failed = true
		return errVMMaintenanceSession
	}
	if !s.providerCurrent() || io.prepare == nil || io.before == nil || io.dispatch == nil || io.after == nil ||
		(action != "stop" && action != "start") {
		return fail()
	}
	h := s.history
	expected := instancePowerExpectation{h.basis.source.host, h.basis.source.boot, h.basis.source.data, h.review.MachineType}
	target := sdkInstancePowerIDTarget{Account: h.review.Account, Project: h.review.Project, Zone: h.review.Zone,
		InstanceID: h.review.Instance.ID, RequestID: requestID, Action: action}
	if !target.valid() || !expected.valid(s.last) || !s.last.Before(until) ||
		until.After(s.until) || until.After(s.requestUntil) ||
		until.After(s.providerBoundary.ValidUntil) || until.After(s.routeBytes.ValidUntil) ||
		until.After(s.last.Add(15*time.Minute)) || s.powerStarted != nil {
		return fail()
	}
	if action == "stop" {
		if s.powerStopped != nil {
			return fail()
		}
	} else if h.review.Action != "restart" || s.powerStopped == nil || requestID == s.powerStopRequest ||
		!s.powerStopped.current(expected, "stop", s.last) {
		return fail()
	}
	prefix := "provider-" + action
	if _, exists := s.journal.records[prefix+"-intent"]; exists {
		return fail()
	}
	ctx, cancel := context.WithTimeout(s.ctx, until.Sub(s.last))
	defer cancel()
	if io.prepare(ctx) != nil || !s.providerCurrent() || ctx.Err() != nil {
		return fail()
	}
	before, err := io.before(ctx, target, expected, h.review.ProjectNumber, until)
	if err != nil || !s.providerCurrent() || ctx.Err() != nil || !before.current(target, expected, s.last) {
		return fail()
	}
	if s.journal.write(prefix+"-intent", struct {
		Schema, ApprovalSHA256, ReviewSHA256, HostIntentSHA256 string
		Target                                                 sdkInstancePowerIDTarget
		Instances                                              [3][]byte
		Disks                                                  [2][2][]byte
		ObservedAt, ValidUntil                                 time.Time
	}{"OriginalVMMaintenancePowerIntentV1", s.approval.Scope().EnvelopeSHA256, h.digest,
		backupHash(s.journal.records["intent"].data), target, before.instances, before.disks, before.observedAt, before.validUntil}) != nil ||
		!s.providerCurrent() || ctx.Err() != nil || !before.current(target, expected, s.last) {
		return fail()
	}
	dispatched := s.last
	raw, dispatchErr := io.dispatch(ctx, target)
	received := s.clock().UTC()
	// Record before checking the canceled context or changed custody.
	if s.journal.write(prefix+"-response", struct {
		Schema, IntentSHA256     string
		Response                 []byte
		TransportSucceeded       bool
		DispatchedAt, ReceivedAt time.Time
	}{"OriginalVMMaintenancePowerResponseV1", backupHash(s.journal.records[prefix+"-intent"].data), raw, dispatchErr == nil, dispatched, received}) != nil {
		return fail()
	}
	submission, parseErr := parseInstancePowerSubmission(raw, target, dispatched, received)
	var observed instancePowerReadback
	succeeded := false
	if dispatchErr == nil && parseErr == nil && s.providerCurrent() && ctx.Err() == nil {
		observed, err = io.after(ctx, submission, expected, h.review.ProjectNumber, until)
		succeeded = err == nil && s.providerCurrent() && ctx.Err() == nil && observed.current(expected, action, s.last)
	}
	if s.journal.write(prefix+"-outcome", struct {
		Schema, IntentSHA256, ResponseSHA256 string
		Succeeded                            bool
		Operation                            []byte
		Instances                            [3][]byte
		Disks                                [2][2][]byte
		ObservedAt, ValidUntil, RecordedAt   time.Time
	}{"OriginalVMMaintenancePowerOutcomeV1", backupHash(s.journal.records[prefix+"-intent"].data),
		backupHash(s.journal.records[prefix+"-response"].data), succeeded, observed.operation,
		observed.instances, observed.disks, observed.observedAt, observed.validUntil, s.clock().UTC()}) != nil ||
		!succeeded || !s.providerCurrent() || ctx.Err() != nil || !observed.current(expected, action, s.last) {
		return fail()
	}
	if action == "stop" {
		s.powerStopped = &observed
		s.powerStopRequest = requestID
	} else {
		s.powerStarted = &observed
	}
	return nil
}

func (s *maintenanceControllerSession) changeOriginalPower(c *ReadClient, action, requestID string, until time.Time) error {
	if c == nil || c.boundary == nil || c.clock == nil {
		return s.refuseReceiptCommand()
	}
	var runtime sdkRuntime
	return s.changePower(action, requestID, until, maintenancePowerIO{
		prepare: func(ctx context.Context) error {
			var err error
			runtime, err = c.sdkRuntime(ctx)
			return err
		},
		before: c.observeOriginalInstancePowerPrecondition,
		dispatch: func(ctx context.Context, target sdkInstancePowerIDTarget) ([]byte, error) {
			return c.boundary.changeOriginalInstancePowerByID(ctx, runtime, target)
		},
		after: func(ctx context.Context, submission instancePowerSubmission, expected instancePowerExpectation, number string, until time.Time) (instancePowerReadback, error) {
			return c.observeOriginalInstancePower(ctx, submission, expected, number, until, time.Second)
		},
	})
}
