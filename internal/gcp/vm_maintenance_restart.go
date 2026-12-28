// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

type OriginalVMRestartOptions struct {
	// Owned.Admission.HostAccess is replaced: the admission, the session and
	// recovery all use SessionAccess.
	Owned OriginalVMMaintenanceOwnedInspectionOptions
	// SessionAccess is the caller-issued SSH credential for the bounded restart.
	SessionAccess    hosttransport.Request
	MaxRecoveryBytes int64
}

// RestartOwnedOriginalVM executes the approved restart under the original live
// owner, with create-only journals and one attempt at each effect. It neither
// acquires nor releases ownership. A failure preserves the lock and journals;
// callers must not retry an ambiguous effect or treat provider RUNNING as
// successful recovery.
func (c *ReadClient) RestartOwnedOriginalVM(ctx context.Context, o OriginalVMRestartOptions) ([]byte, error) {
	complete, err := c.restartOwnedOriginalVM(ctx, o)
	if err != nil {
		return nil, err
	}
	return complete.result(c.clock().UTC())
}

func (c *ReadClient) restartOwnedOriginalVM(ctx context.Context, o OriginalVMRestartOptions) (*originalVMRestartCompletion, error) {
	return c.restartOwnedOriginalVMWithCredentials(ctx, o, issuedMaintenanceHostCredential(o.SessionAccess), false)
}

// credential supplies the preparation credential when the admission takes it.
// With renew, recovery issues its own credential after the stop/start.
func (c *ReadClient) restartOwnedOriginalVMWithCredentials(ctx context.Context, o OriginalVMRestartOptions, credential *maintenanceHostCredential, renew bool) (*originalVMRestartCompletion, error) {
	var parent *maintenanceControllerSession
	fail := func() (*originalVMRestartCompletion, error) {
		if refused := parent.refusalName(); refused != "" {
			return nil, refusalError{errVMMaintenanceSession, refused}
		}
		return nil, errVMMaintenanceSession
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil ||
		o.Owned.Owner == nil || credential == nil || o.MaxRecoveryBytes <= 0 || o.MaxRecoveryBytes > 1<<40 {
		return fail()
	}
	o.Owned.Admission.RunningForecastJSON = bytes.Clone(o.Owned.Admission.RunningForecastJSON)
	o.Owned.Admission.RetainedForecastJSON = bytes.Clone(o.Owned.Admission.RetainedForecastJSON)
	h, err := readOriginalVMMaintenanceHistory(o.Owned.Admission.Directory, o.Owned.Admission.Approval.PlanJSON(), c.clock().UTC())
	if err != nil || h.review.Action != "restart" {
		return fail()
	}
	stopID, err := newMonitoringRequestID()
	if err != nil {
		return fail()
	}
	startID, err := newMonitoringRequestID()
	if err != nil || startID == stopID {
		return fail()
	}
	var resumed *maintenanceResumeController
	var verified []byte
	var finalHealthAt, finalUntil time.Time
	session, err := c.duringOwnedOriginalVMMaintenancePhases(ctx, o.Owned, credential, func(s *maintenanceControllerSession) error {
		parent = s
		return s.prepareOriginalRestart(c, o.Owned.Owner, o.Owned.Admission, o.MaxRecoveryBytes)
	}, func(s *maintenanceControllerSession) error {
		for index, action := range []string{"stop", "start"} {
			// Each power change gets its own fresh provider check and the
			// per-operation limit used elsewhere for a power operation.
			s.mu.Lock()
			now := s.clock().UTC()
			until := maintenanceEarliestDeadline(now, s.until, now.Add(15*time.Minute))
			s.mu.Unlock()
			id := stopID
			if index == 1 {
				id = startID
			}
			if until.IsZero() || s.changeOriginalPower(c, action, id, until, o.Owned.Admission.RunningForecastJSON, o.Owned.Admission.RetainedForecastJSON) != nil {
				return s.refuseAt("VM " + action)
			}
		}
		phase, err := s.beginRecoveryPhase(o.Owned.Owner)
		if err != nil {
			return err
		}
		access, _, issued := credential.current()
		if !issued {
			return errVMMaintenanceSession
		}
		if renew {
			fresh, err := phase.issueCredential(c)
			if err != nil {
				return err
			}
			access = fresh.access
		}
		var completion, resumeJournal, controllerCompletion string
		err = phase.duringRecovery(access,
			func(callCtx context.Context, public ed25519.PublicKey, signed []byte,
				work func(context.Context, *hosttransport.MaintenanceSession) error) error {
				return c.duringOriginalVMMaintenanceResumeSession(callCtx, s.history, access, public, signed, work)
			}, func(child *maintenanceResumeController) error {
				resumed = child
				if err := child.recoverOriginalRestart(c, o.Owned.Owner, o.Owned.Admission, o.MaxRecoveryBytes); err != nil {
					return err
				}
				child.mu.Lock()
				defer child.mu.Unlock()
				raw, err := json.Marshal(child.completed)
				if err != nil || !child.controllerCompleted || child.completionHealth == nil || child.completionRecovery == nil {
					return errVMMaintenanceSession
				}
				completion = backupHash(raw)
				resumeJournal = maintenanceJournalDigest(child.journal)
				controllerCompletion = backupHash(child.journal.data("completed"))
				finalHealthAt = child.completionHealth.Health.Health.ObservedAt
				finalUntil = maintenanceEarliestDeadline(c.clock().UTC(), child.until, child.requestUntil,
					child.completionRecovery.PITR.ValidUntil, child.completionRecovery.Route.ValidUntil, child.completionRecovery.Boundary.ValidUntil)
				if finalUntil.IsZero() || !maintenanceNonzeroHash(resumeJournal) {
					return errVMMaintenanceSession
				}
				return nil
			})
		if err != nil {
			return err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		now := c.clock().UTC()
		if s.failed || s.ctx.Err() != nil || !now.Before(finalUntil) || now.Sub(finalHealthAt) > maintenanceFinalHealthWindow ||
			!maintenanceJournalUnchanged(s.journal) {
			s.failed = true
			return errVMMaintenanceSession
		}
		if s.journal.write("restart-verified", struct {
			Schema, ApprovalSHA256, ReviewSHA256, StopOutcomeSHA256, StartOutcomeSHA256 string
			ResumeJournalSHA256, HostCompletionSHA256, ControllerCompletionSHA256       string
			VerifiedAt, ValidUntil                                                      time.Time
		}{"OriginalVMRestartVerifiedV1", s.approval.Scope().EnvelopeSHA256, s.history.digest,
			backupHash(s.journal.data("provider-stop-outcome")), backupHash(s.journal.data("provider-start-outcome")),
			resumeJournal, completion, controllerCompletion, now, finalUntil}) != nil || !maintenanceJournalUnchanged(s.journal) {
			s.failed = true
			return errVMMaintenanceSession
		}
		verified = bytes.Clone(s.journal.data("restart-verified"))
		return nil
	})
	now := c.clock().UTC()
	// An admission refusal precedes the session, so no session names it.
	var named refusalError
	if err != nil && parent.refusalName() == "" && errors.As(err, &named) {
		return nil, named
	}
	// The verified record above was written inside the one-minute provider and
	// recovery evidence (finalUntil). Closing the owned stage then re-reads the
	// lock owner, about 30 s at live provider speed, so what follows is bounded
	// by the final health window, the session and the approval (owner decision
	// 2026-12-05), not by that evidence again: the live-timings run 80003060
	// refused here a second after it lapsed, with the restart verified.
	if err != nil || parent == nil || len(verified) == 0 || len(session) == 0 || ctx.Err() != nil ||
		now.Before(finalHealthAt) || now.Sub(finalHealthAt) > maintenanceFinalHealthWindow ||
		!maintenanceJournalUnchanged(parent.journal) {
		return fail()
	}
	if parent.journal.write("restart-completed", struct {
		Schema      string
		Verified    json.RawMessage
		HostSession json.RawMessage
		CompletedAt time.Time
	}{"OriginalVMRestartCompletedV1", verified, session, now}) != nil || !maintenanceJournalUnchanged(parent.journal) {
		return fail()
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(now) || finished.Sub(finalHealthAt) > maintenanceFinalHealthWindow {
		return fail()
	}
	parent.mu.Lock()
	sessionUntil := parent.until
	parent.mu.Unlock()
	releaseUntil := maintenanceEarliestDeadline(finished, sessionUntil, finalHealthAt.Add(maintenanceFinalHealthWindow))
	if releaseUntil.IsZero() {
		return fail()
	}
	completed := &originalVMRestartCompletion{parent: parent, resumed: resumed, owner: o.Owned.Owner,
		healthAt: finalHealthAt, verifiedAt: finished, until: releaseUntil,
		data: bytes.Clone(parent.journal.data("restart-completed"))}
	if _, err := completed.result(finished); err != nil {
		return fail()
	}
	return completed, nil
}

// Every supplied bound must be a live UTC deadline. Missing bounds never
// silently become an unbounded operation.
func maintenanceEarliestDeadline(now time.Time, bounds ...time.Time) time.Time {
	if !iamValidUTC(now) || len(bounds) == 0 {
		return time.Time{}
	}
	var result time.Time
	for _, bound := range bounds {
		if !iamValidUTC(bound) || !now.Before(bound) {
			return time.Time{}
		}
		if result.IsZero() || bound.Before(result) {
			result = bound
		}
	}
	return result
}

func (s *maintenanceControllerSession) restartDeadline() time.Time {
	if s == nil {
		return time.Time{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current() {
		return time.Time{}
	}
	// The restart may later use a fresh recovery credential, but commands on
	// the preparation stream cannot outlive its original credential.
	// Initial host admission authorizes sending the fence command; exchange
	// refuses to send begin once it has lapsed. The host's answer is bounded by
	// the signed request, not by the admission: before it writes the fence the
	// host re-reads ownership and re-runs the quiescence check against the
	// reviewed evidence, which takes longer than the one-minute compute and
	// quiescence observations leave after the stream opens (owner decision
	// 2026-12-16, live attempt 157: the host had 6 s). Once acknowledged, the
	// live owner/request and fresh per-stage proofs govern preparation.
	if !s.fenceAcknowledged && !s.last.Before(s.admissionUntil) {
		return time.Time{}
	}
	return maintenanceEarliestDeadline(s.last, s.until, s.requestUntil, s.preparationUntil)
}

// restartStopChainAllowance is how long the held host request must still
// last for a stop stage to need no renewal: stop-services (whose clean-exit
// wait may use the rest of the request) and the engine's provider check.
const restartStopChainAllowance = 60 * time.Second

// restartBeforeVMReadAllowance is how much of the signed host request must
// remain when a pre-stop provider check reaches its VM read; less, and the
// request is renewed there. It covers the VM read and its rechecks (about 17 s
// live) and leaves the stop about 80 s of the request, so the stop needs no
// renewal inside the one-minute check (live attempt 176 renewed after the
// check).
const restartBeforeVMReadAllowance = restartStopChainAllowance + 40*time.Second

// restartEngineStopAllowance covers stop-engine and the finish that runs on
// the held request once the engine is stopped. It is shorter: the engine's
// own provider check has just completed and a renewal would consume it.
const restartEngineStopAllowance = 30 * time.Second

// refreshRestartBeforeStop renews before a stop stage only when the held
// request cannot cover the rest of that stage. The stop command must start
// on the host inside the provider check, which lasts one minute from its VM
// read; a renewal signs from fresh ownership reads (about 45 s at live
// provider speed) and cannot extend that bound. Live attempt 170 renewed with
// 79 s of the request left, and the provider check expired before
// stop-services was sent.
func (s *maintenanceControllerSession) refreshRestartBeforeStop(owner *control.DeploymentOwnership) error {
	return s.refreshRestartBeforeStopWithin(owner, restartStopChainAllowance)
}

func (s *maintenanceControllerSession) refreshRestartBeforeStopWithin(owner *control.DeploymentOwnership, allowance time.Duration) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	s.mu.Lock()
	covered := owner != nil && s.current() && !s.requestUntil.Before(s.last.Add(allowance))
	s.mu.Unlock()
	if covered {
		return nil
	}
	return s.refreshRestartIfNeeded(owner)
}

// extendsMaintenanceRequest reports whether a newly signed request lasts longer
// than the held one. A request lasts no longer than the owner's latest lock
// renewal, so one signed soon after another can end at the same time. The host
// accepts only a longer one; the held request is then as good and is kept
// (live-timings run bf92da0d refused a renewal seven seconds after another).
// An unreadable request is left to refresh, which refuses it by name.
func extendsMaintenanceRequest(signed []byte, held time.Time) bool {
	var envelope hostoperation.MaintenanceEnvelope
	var request hostoperation.MaintenanceRequest
	return !canonicalGrowthRecord(signed, &envelope) || !canonicalGrowthRecord(envelope.Request, &request) || request.ValidUntil.After(held)
}

// stopServicesRenewing stops the services while the next host request is
// signed, and sends that request as soon as they have stopped. The host takes
// no other command during the stop, which uses most of the held request, and
// signing alone takes 10 to 45 s at live provider speed: a renewal that only
// started afterwards outlived the held request (live-timings run bf65d403).
func (s *maintenanceControllerSession) stopServicesRenewing(owner *control.DeploymentOwnership, until time.Time) error {
	if s == nil || owner == nil {
		return s.refuseReceiptCommand()
	}
	s.renewal.Lock()
	defer s.renewal.Unlock()
	s.mu.Lock()
	held, limit := s.requestUntil, s.approval.ValidUntil()
	s.mu.Unlock()
	type renewal struct {
		signed []byte
		err    error
	}
	next, stopped := make(chan renewal, 1), make(chan struct{})
	go func() {
		// Before the owner's next lock renewal a new request ends with the held
		// one, so sign again until it lasts long enough for the check that
		// follows. Signing may renew the lock: it is never cancelled, only not
		// repeated once the stop has ended.
		for {
			signed, err := owner.SignedVMMaintenanceHostRequest(s.ctx, s.approval, s.key, s.history.basis.boot.grant.SessionKeySHA256())
			if err != nil || extendsMaintenanceRequest(signed, held.Add(restartEngineStopAllowance)) || extendsMaintenanceRequest(signed, limit.Add(-time.Nanosecond)) {
				next <- renewal{signed, err}
				return
			}
			select {
			case <-stopped:
				next <- renewal{signed, nil}
				return
			case <-time.After(5 * time.Second):
			}
		}
	}()
	err := s.stopServices(until)
	close(stopped)
	renewed := <-next
	if err != nil {
		return err
	}
	s.mu.Lock()
	covered := s.current() && (!s.requestUntil.Before(s.last.Add(restartRequestRenewalMargin)) || !s.requestUntil.Before(limit))
	s.mu.Unlock()
	if covered {
		return nil
	}
	if renewed.err != nil {
		return s.refuseAt("request renewal during service stop > signing", renewed.err)
	}
	s.mu.Lock()
	kept := s.current() && !extendsMaintenanceRequest(renewed.signed, s.requestUntil)
	s.mu.Unlock()
	if kept {
		// The next stage renews again before it runs.
		return nil
	}
	deadline := s.restartDeadline()
	if deadline.IsZero() {
		return s.refuseAt("request renewal during service stop > deadline")
	}
	return s.refresh(renewed.signed, deadline)
}

func (s *maintenanceControllerSession) refreshRestartIfNeeded(owner *control.DeploymentOwnership) error {
	return s.refreshRestartWithin(owner, restartRequestRenewalMargin)
}

// refreshRestartWithin renews the signed host request when less than margin
// of it remains. Renewals run one at a time (renewal): a provider check
// renews before its VM read while the background loop of whileRenewing may
// also renew, and the second must see the first's request.
func (s *maintenanceControllerSession) refreshRestartWithin(owner *control.DeploymentOwnership, margin time.Duration) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	s.renewal.Lock()
	defer s.renewal.Unlock()
	s.mu.Lock()
	if owner == nil || !s.current() {
		s.mu.Unlock()
		return s.refuseAt("request renewal > session not current")
	}
	// A request already at the approval limit cannot gain time from refresh.
	// Retain it while current; every command still enforces the same expiry.
	// Renew with most of the request's ~110 s still left: signing reads the
	// lock owner, which at live provider speed can take tens of seconds, and
	// the old request must still be current when the refresh is sent.
	needed := s.requestUntil.Sub(s.last) < margin && s.requestUntil.Before(s.approval.ValidUntil())
	s.mu.Unlock()
	if !needed {
		return nil
	}
	signed, err := owner.SignedVMMaintenanceHostRequest(s.ctx, s.approval, s.key, s.history.basis.boot.grant.SessionKeySHA256())
	if err != nil {
		return s.refuseAt("request renewal > signing", err)
	}
	// The refresh's deadline is taken after signing, from the still-current
	// request and session bounds.
	s.mu.Lock()
	if s.current() && !extendsMaintenanceRequest(signed, s.requestUntil) {
		s.mu.Unlock()
		return nil
	}
	bounds := []time.Time{s.until, s.requestUntil, s.preparationUntil}
	if !s.fenceAcknowledged {
		bounds = append(bounds, s.admissionUntil)
	}
	until := maintenanceEarliestDeadline(s.clock().UTC(), bounds...)
	s.mu.Unlock()
	if until.IsZero() {
		return s.refuseAt("request renewal > deadline")
	}
	return s.refresh(signed, until)
}

func (s *maintenanceControllerSession) prepareOriginalRestart(c *ReadClient, owner *control.DeploymentOwnership,
	admission OriginalVMMaintenanceAdmissionOptions, maxBytes int64) error {
	if err := s.begin(s.restartDeadline()); err != nil {
		return err
	}
	for _, stage := range []func(time.Time) error{
		func(until time.Time) error { _, err := s.pausePITR(until); return err },
		func(until time.Time) error { _, err := s.drainPITR(until); return err },
		// The paused route reaches DR only through one more run of the hourly
		// transfer (live attempt 163; owner decision 17 Dec 2026: copy on
		// demand). It runs after the drain and before the bridge: the bridged
		// window must still be under 30 s old when the stored chunk is
		// verified, and the run takes longer (live attempt 166 refused at
		// PITR bytes with the run between them).
		func(time.Time) error {
			var catchUpErr error
			if err := s.whileRenewing(owner, func() error { catchUpErr = s.catchUpDRCopy(c); return catchUpErr }); err != nil {
				return s.refuseAt("DR copy catch-up", catchUpErr)
			}
			return nil
		},
		func(until time.Time) error { _, err := s.bridgePITR(until); return err },
	} {
		if err := s.refreshRestartIfNeeded(owner); err != nil {
			return err
		}
		if err := stage(s.restartDeadline()); err != nil {
			return err
		}
	}
	if err := s.refreshRestartIfNeeded(owner); err != nil {
		return err
	}
	if err := s.verifyRecoveryForStop(c, owner, admission.RunningForecastJSON, admission.RetainedForecastJSON, maxBytes); err != nil {
		return err
	}
	// The pre-stop provider check admits the service signals; the engine stop
	// gets its own fresh provider check once the services have exited (owner
	// decision 2026-12-20).
	for _, stage := range []struct {
		allowance time.Duration
		run       func(time.Time) error
	}{
		{restartStopChainAllowance, func(until time.Time) error { return s.stopServicesRenewing(owner, until) }},
		{restartStopChainAllowance, func(time.Time) error {
			return s.verifyProviderForEngineStop(c, owner, admission.RunningForecastJSON, admission.RetainedForecastJSON)
		}},
		{restartEngineStopAllowance, s.stopEngine},
	} {
		if err := s.refreshRestartBeforeStopWithin(owner, stage.allowance); err != nil {
			return err
		}
		if err := stage.run(s.restartDeadline()); err != nil {
			return err
		}
	}
	// The host accepts no refresh once its engine is stopped
	// (hostoperation.MaintenanceCommandAllowed), so finish runs on the request
	// already held; a renewal attempt here refused a slow but valid restart
	// (GitHub race run 47989058614, 78 s of the request still left).
	return s.finishStoppedHost(s.restartDeadline())
}

func (s *maintenanceResumeController) restartDeadline() time.Time {
	if s == nil {
		return time.Time{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current() {
		return time.Time{}
	}
	return maintenanceEarliestDeadline(s.last, s.until, s.requestUntil)
}

func (s *maintenanceResumeController) refreshRestartIfNeeded(owner *control.DeploymentOwnership) error {
	return s.refreshRestartWithin(owner, restartRequestRenewalMargin)
}

// refreshRestartWithin renews the signed host request when less than margin
// of it remains, one renewal at a time (see the preparation session's).
func (s *maintenanceResumeController) refreshRestartWithin(owner *control.DeploymentOwnership, margin time.Duration) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	s.renewal.Lock()
	defer s.renewal.Unlock()
	s.mu.Lock()
	if owner == nil || !s.current() {
		s.mu.Unlock()
		return s.refuse()
	}
	// Refresh cannot extend the approval. A capped live request remains usable
	// until its existing deadline, which current and every exchange enforce.
	needed := s.requestUntil.Sub(s.last) < margin && s.requestUntil.Before(s.parent.approval.ValidUntil())
	until := maintenanceEarliestDeadline(s.last, s.until, s.requestUntil)
	s.mu.Unlock()
	if !needed {
		return nil
	}
	p := s.parent
	signed, err := owner.SignedVMMaintenanceHostRequest(s.ctx, p.approval, p.key, p.history.basis.boot.grant.SessionKeySHA256())
	if err != nil || until.IsZero() {
		return s.refuse()
	}
	s.mu.Lock()
	kept := s.current() && !extendsMaintenanceRequest(signed, s.requestUntil)
	s.mu.Unlock()
	if kept {
		return nil
	}
	return s.refresh(signed, until)
}

func (s *maintenanceResumeController) recoverOriginalRestart(c *ReadClient, owner *control.DeploymentOwnership,
	admission OriginalVMMaintenanceAdmissionOptions, maxBytes int64) error {
	if err := s.begin(s.restartDeadline()); err != nil {
		return err
	}
	for _, stage := range []func(time.Time) error{s.startEngine, s.resumeServices,
		func(until time.Time) error { _, err := s.observeHealth(until); return err }} {
		if err := s.refreshRestartIfNeeded(owner); err != nil {
			return err
		}
		if err := stage(s.restartDeadline()); err != nil {
			return err
		}
	}
	if err := s.refreshRestartIfNeeded(owner); err != nil {
		return err
	}
	if err := s.verifyRecovery(c, owner, admission.RunningForecastJSON, admission.RetainedForecastJSON, maxBytes); err != nil {
		return err
	}
	if err := s.resumePITR(s.restartDeadline()); err != nil {
		return err
	}
	recovered := false
	for range vmmaintenance.MaxRecoveryProbes {
		if err := s.refreshRestartIfNeeded(owner); err != nil {
			return err
		}
		pending, err := s.observeRecoveredHealth(s.restartDeadline())
		if err != nil {
			return err
		}
		if !pending {
			recovered = true
			break
		}
		if err := s.refreshRestartIfNeeded(owner); err != nil {
			return err
		}
		if err := waitMaintenanceRecoveryProbe(s.ctx, s.parent.clock, s.restartDeadline()); err != nil {
			return s.refuse()
		}
	}
	if !recovered {
		return s.refuse()
	}
	if err := s.refreshRestartIfNeeded(owner); err != nil {
		return err
	}
	if err := s.verifyCompletionRecovery(c, owner, admission.RunningForecastJSON, admission.RetainedForecastJSON, maxBytes); err != nil {
		return err
	}
	for _, stage := range []func(time.Time) error{s.observeCompletionHealth, s.completeBoot, s.complete, s.finish} {
		if err := stage(s.restartDeadline()); err != nil {
			return err
		}
	}
	return nil
}

// maintenanceRecoveryProbeInterval is the wait between recovered-health
// probes; package tests shorten it.
var maintenanceRecoveryProbeInterval = vmmaintenance.RecoveryProbeInterval

func waitMaintenanceRecoveryProbe(ctx context.Context, clock func() time.Time, until time.Time) error {
	if ctx == nil || ctx.Err() != nil || clock == nil {
		return errVMMaintenanceSession
	}
	now := clock().UTC()
	if !iamValidUTC(now) || !iamValidUTC(until) || !now.Add(maintenanceRecoveryProbeInterval).Before(until) {
		return errVMMaintenanceSession
	}
	timer := time.NewTimer(maintenanceRecoveryProbeInterval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return errVMMaintenanceSession
	case <-timer.C:
		at := clock().UTC()
		if ctx.Err() != nil || at.Before(now) || !at.Before(until) {
			return errVMMaintenanceSession
		}
		return nil
	}
}

// restartRequestRenewalMargin is how much of the signed host request's
// lifetime may remain when the restart renews it.
const restartRequestRenewalMargin = 80 * time.Second
