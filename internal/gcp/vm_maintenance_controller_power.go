// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

type maintenancePowerIO struct {
	// boundary is a fresh provider check (cost, recovery and compute) that
	// admits this one power dispatch.
	boundary func(context.Context) (vmmaintenance.ProviderBoundary, error)
	prepare  func(context.Context) error
	before   func(context.Context, sdkInstancePowerIDTarget, instancePowerExpectation, string, time.Time) (instancePowerPrecondition, error)
	dispatch func(context.Context, sdkInstancePowerIDTarget) ([]byte, error)
	after    func(context.Context, instancePowerSubmission, instancePowerExpectation, string, time.Time) (instancePowerReadback, error)
}

// providerCurrent is deliberately separate from current: finish closes the host
// command protocol but does not release the continuous owner enclosing work.
// Only that still-live callback may progress to provider effects. Once it
// returns, duringOwnedOriginalVMMaintenanceSession consumes the entire session.
// The host-acknowledged provider check, route bytes and signed request admitted
// the host's stop; they no longer bound provider effects once the host stream
// is closed. Each power dispatch has its own fresh provider check instead
// (owner decision 2026-12-05: the one-minute check and two-minute request
// cannot cover host stop, stream close, VM stop and start at real speed).
func (s *maintenanceControllerSession) providerCurrent() bool {
	if s == nil || s.failed || s.recoveryPhase != nil || !s.finished || s.ctx == nil || s.ctx.Err() != nil ||
		s.clock == nil || s.history == nil || s.journal == nil ||
		s.servicesStopped == nil || s.engineStopped == nil ||
		s.providerBoundary == nil || s.routeBytes == nil || s.sequence == 0 {
		return false
	}
	now := s.clock().UTC()
	ok := !now.Before(s.last) && now.Before(s.until) &&
		s.approval.ValidAt(now) && s.history.current(now) &&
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
	// Refusals are numbered in source order; the first refusal name wins.
	fail := func(step int) error {
		s.failed = true
		if s.refusal == "" {
			s.refusal = fmt.Sprintf("VM %s > step %d", action, step)
		}
		return errVMMaintenanceSession
	}
	if !s.providerCurrent() || io.boundary == nil || io.prepare == nil || io.before == nil || io.dispatch == nil || io.after == nil ||
		(action != "stop" && action != "start") {
		return fail(1)
	}
	entered := s.last
	h := s.history
	expected := instancePowerExpectation{h.basis.source.host, h.basis.source.boot, h.basis.source.data, h.review.MachineType}
	target := sdkInstancePowerIDTarget{Account: h.review.Account, Project: h.review.Project, Zone: h.review.Zone,
		InstanceID: h.review.Instance.ID, RequestID: requestID, Action: action}
	if !target.valid() || !expected.valid(s.last) || !s.last.Before(until) ||
		until.After(s.until) || until.After(s.last.Add(15*time.Minute)) || s.powerStarted != nil {
		return fail(2)
	}
	if action == "stop" {
		if s.powerStopped != nil {
			return fail(3)
		}
	} else if h.review.Action != "restart" || s.powerStopped == nil || requestID == s.powerStopRequest ||
		!s.powerStopped.current(expected, "stop", s.last) {
		return fail(4)
	}
	prefix := "provider-" + action
	if _, exists := s.journal.records[prefix+"-intent"]; exists {
		return fail(5)
	}
	if _, exists := s.journal.records[prefix+"-boundary"]; exists {
		return fail(6)
	}
	ctx, cancel := context.WithTimeout(s.ctx, until.Sub(s.last))
	defer cancel()
	// The dispatch must happen inside this check; the operation and its
	// readback are then bounded by until, the session and the live owner.
	boundary, err := io.boundary(ctx)
	if err != nil && s.refusal == "" {
		s.refusal = refusalStage(fmt.Sprintf("VM %s > provider check", action), err)
	}
	if err != nil || !s.providerCurrent() || ctx.Err() != nil || boundary.ObservedAt.Before(entered) ||
		!boundary.Matches(h.digest, s.approval.Scope().EnvelopeSHA256, h.review.RecoverySHA256, s.last) ||
		s.journal.write(prefix+"-boundary", boundary) != nil || !s.providerCurrent() {
		return fail(7)
	}
	admitted := func() bool {
		return boundary.Matches(h.digest, s.approval.Scope().EnvelopeSHA256, h.review.RecoverySHA256, s.last)
	}
	if io.prepare(ctx) != nil || !s.providerCurrent() || ctx.Err() != nil || !admitted() {
		return fail(8)
	}
	before, err := io.before(ctx, target, expected, h.review.ProjectNumber, until)
	if err != nil || !s.providerCurrent() || ctx.Err() != nil || !admitted() || !before.current(target, expected, s.last) {
		return fail(9)
	}
	if s.journal.write(prefix+"-intent", struct {
		Schema, ApprovalSHA256, ReviewSHA256, HostIntentSHA256 string
		Target                                                 sdkInstancePowerIDTarget
		Instances                                              [3][]byte
		Disks                                                  [2][2][]byte
		ObservedAt, ValidUntil                                 time.Time
	}{"OriginalVMMaintenancePowerIntentV1", s.approval.Scope().EnvelopeSHA256, h.digest,
		backupHash(s.journal.records["intent"].data), target, before.instances, before.disks, before.observedAt, before.validUntil}) != nil ||
		!s.providerCurrent() || ctx.Err() != nil || !admitted() || !before.current(target, expected, s.last) {
		return fail(10)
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
		return fail(11)
	}
	submission, parseErr := parseInstancePowerSubmission(raw, target, dispatched, received)
	var observed instancePowerReadback
	succeeded := false
	// outcome names, in fixed text, why the power change did not succeed.
	outcome := ""
	switch {
	case dispatchErr != nil:
		outcome = "dispatch"
	case parseErr != nil:
		outcome = "operation response"
	case !s.providerCurrent() || ctx.Err() != nil:
		outcome = "custody before readback"
	default:
		observed, err = io.after(ctx, submission, expected, h.review.ProjectNumber, until)
		switch {
		case err != nil:
			outcome = refusalStage("readback", err)
		case !s.providerCurrent() || ctx.Err() != nil:
			outcome = "custody after readback"
		case !observed.current(expected, action, s.last):
			outcome = "readback state"
		default:
			succeeded = true
		}
	}
	if outcome != "" && s.refusal == "" {
		s.refusal = fmt.Sprintf("VM %s > %s", action, outcome)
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
		return fail(12)
	}
	if action == "stop" {
		s.powerStopped = &observed
		s.powerStopRequest = requestID
	} else {
		s.powerStarted = &observed
	}
	return nil
}

func (s *maintenanceControllerSession) changeOriginalPower(c *ReadClient, action, requestID string, until time.Time, running, retained []byte) error {
	if c == nil || c.boundary == nil || c.clock == nil {
		return s.refuseReceiptCommand()
	}
	return s.changePower(action, requestID, until, maintenancePowerIO{
		boundary: func(ctx context.Context) (vmmaintenance.ProviderBoundary, error) {
			return c.inspectOriginalVMMaintenanceProviderBoundary(ctx, s.history, s.approval, running, retained, action == "start")
		},
		// The power change uses official clients only; no local SDK is pinned.
		prepare: func(ctx context.Context) error { return ctx.Err() },
		before:  c.observeOriginalInstancePowerPrecondition,
		dispatch: func(ctx context.Context, target sdkInstancePowerIDTarget) ([]byte, error) {
			return c.changeOriginalInstancePowerByID(ctx, target)
		},
		after: func(ctx context.Context, submission instancePowerSubmission, expected instancePowerExpectation, number string, until time.Time) (instancePowerReadback, error) {
			return c.observeOriginalInstancePower(ctx, submission, expected, number, until, time.Second)
		},
	})
}
