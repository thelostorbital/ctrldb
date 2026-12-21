// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

type maintenanceControllerReads struct {
	admission func(context.Context) ([]byte, error)
	during    func(context.Context, ed25519.PublicKey, []byte, func(context.Context, *hosttransport.MaintenanceSession) error) error
}

// This internal controller boundary supplies ownership, authentication and
// forensic ordering. work must supply the concrete recovery/provider checks and
// semantic receipt validators for every stage. RestartOwnedOriginalVM connects
// those stages without releasing this owner between preparation and recovery.
func duringOwnedOriginalVMMaintenanceSession(ctx context.Context, h *originalVMMaintenanceHistory, approval control.DeploymentApproval, owner *control.DeploymentOwnership, key crypto.Signer, credential *maintenanceHostCredential, clock func() time.Time, reads maintenanceControllerReads, work func(*maintenanceControllerSession) error) ([]byte, error) {
	return duringOwnedOriginalVMMaintenancePhases(ctx, h, approval, owner, key, credential, clock, reads, work, nil)
}

// A restart may continue under the same owner after its preparation stream has
// closed successfully. The old wire is consumed before provider work begins.
// The admission takes the host credential (it may be issued only then); the
// session checks that credential and its evidence once the admission returns.
func duringOwnedOriginalVMMaintenancePhases(ctx context.Context, h *originalVMMaintenanceHistory, approval control.DeploymentApproval, owner *control.DeploymentOwnership, key crypto.Signer, credential *maintenanceHostCredential, clock func() time.Time, reads maintenanceControllerReads, work, after func(*maintenanceControllerSession) error) ([]byte, error) {
	// refused names an admission refusal, which happens before a session (and
	// its own refusal name) exists. Fixed text only.
	var refused string
	// refuse records the first named refusal before a session exists.
	refuse := func(stage string) error {
		if refused == "" {
			refused = stage
		}
		return errVMMaintenanceSession
	}
	fail := func() ([]byte, error) {
		if refused != "" {
			return nil, refusalError{errVMMaintenanceSession, refused}
		}
		return nil, errVMMaintenanceSession
	}
	if ctx == nil || ctx.Err() != nil || h == nil || owner == nil || credential == nil || clock == nil || work == nil || reads.admission == nil || reads.during == nil {
		return fail()
	}
	public, err := controllerkey.PublicKey(key)
	if err != nil {
		return fail()
	}
	started := clock().UTC()
	if !h.current(started) || !h.review.PITREnabled || !approval.ValidAt(started) || backupHash(approval.PlanJSON()) != h.digest || backupHash(public) != h.basis.boot.grant.SessionKeySHA256() {
		return fail()
	}
	if after != nil && h.review.Action != "restart" {
		return fail()
	}
	// A session alone ends with its credential (bound below once issued); a
	// restart continues after the preparation stream for up to its limit
	// (vmmaintenance.MaxRestartDuration).
	until := started.Add(vmmaintenance.MaxRestartDuration)
	// The session never claims more time than its caller's context allows:
	// its commands and the host stream end together.
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline.UTC()
	}
	for _, bound := range []time.Time{approval.ValidUntil(), h.basis.recovery.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	var journal *deploymentWriteJournalFiles
	var finalOutcome string
	var session *maintenanceControllerSession
	defer func() {
		if session != nil {
			session.mu.Lock()
			session.failed = true
			session.mu.Unlock()
		}
	}()
	var access hosttransport.Request
	var issuedEvidence *maintenanceCredentialEvidence
	evidence, err := control.DuringVMMaintenanceStage(ctx, owner, approval, until, func(callCtx context.Context) error {
		provider, err := reads.admission(callCtx)
		if err != nil {
			return refuse(refusalStage("admission", err))
		}
		var admission struct {
			Schema, ApprovalSHA256, ReviewSHA256, ServiceEvidenceSHA256 string
			ValidUntil                                                  time.Time
		}
		if err != nil || json.Unmarshal(provider, &admission) != nil || admission.Schema != "OriginalVMMaintenanceAdmissionV1" || admission.ApprovalSHA256 != approval.Scope().EnvelopeSHA256 || admission.ReviewSHA256 != h.digest || admission.ServiceEvidenceSHA256 != h.review.ServiceEvidenceSHA256 || !clock().UTC().Before(admission.ValidUntil) || !h.current(clock().UTC()) {
			return refuse("admission result")
		}
		var issued bool
		access, issuedEvidence, issued = credential.current()
		if now := clock().UTC(); !issued || !originalMaintenanceAccessMatches(h.basis, access, now, vmmaintenance.MaxRestartDuration) || issuedEvidence != nil && !issuedEvidence.admits(h, approval, access, now) {
			return refuse("host access after admission")
		}
		if after == nil && access.ExpiresAt.Before(until) {
			until = access.ExpiresAt
		}
		// The admission's host evidence lasts at most 30 s, so the first
		// request is signed from the newest verified renewal without another
		// provider round trip (live attempts 172 and 173 renewed here and
		// outlived it).
		signed, err := owner.SignedNewestVMMaintenanceHostRequest(callCtx, approval, key, h.basis.boot.grant.SessionKeySHA256())
		if err != nil {
			return refuse("request signing")
		}
		var envelope hostoperation.MaintenanceEnvelope
		var request hostoperation.MaintenanceRequest
		if !canonicalGrowthRecord(signed, &envelope) || !canonicalGrowthRecord(envelope.Request, &request) {
			return refuse("signed request")
		}
		if !clock().UTC().Before(admission.ValidUntil) {
			return refuse("admission expired after signing")
		}
		parsed, err := hostoperation.ParseMaintenanceRequest(envelope.Request, clock().UTC())
		if err != nil {
			return refuse("signed request")
		}
		journal, err = prepareMaintenanceCommandJournal(h.basis.source.directory, approval, signed, provider, clock().UTC(), until)
		if err != nil {
			return refuse("command journal")
		}
		var callbacks atomic.Int32
		if issuedEvidence != nil && !issuedEvidence.admits(h, approval, access, clock().UTC()) {
			return refuse("host access before session")
		}
		// The stream ends at until: the credential's expiry for a session alone,
		// the restart's time limit for a restart, whose open stream may
		// outlive its login certificate (owner decision 2026-12-05).
		streamCtx, stopStream := context.WithDeadline(callCtx, until)
		defer stopStream()
		err = reads.during(streamCtx, public, signed, func(sessionCtx context.Context, wire *hosttransport.MaintenanceSession) error {
			if callbacks.Add(1) != 1 || sessionCtx == nil || wire == nil {
				return refuse("session open")
			}
			defer func() { _ = wire.Close() }()
			challenge, err := wire.Challenge()
			if err != nil || sessionCtx.Err() != nil {
				return refuse("session challenge")
			}
			now := clock().UTC()
			if now.Before(started) || !now.Before(admission.ValidUntil) {
				return refuse("admission expired before challenge")
			}
			if !h.current(now) || !maintenanceJournalUnchanged(journal) || journal.write("challenge", challenge) != nil {
				return refuse("challenge record")
			}
			session = &maintenanceControllerSession{preparationCredential: issuedEvidence, owner: owner, history: h, request: parsed, ctx: sessionCtx, wire: wire, journal: journal, approval: approval, key: key, public: public, clock: clock, until: until, requestUntil: request.ValidUntil, admissionUntil: admission.ValidUntil, preparationUntil: until, last: now}
			if issuedEvidence != nil {
				if !issuedEvidence.admits(h, approval, access, clock().UTC()) || journal.write("credential-admission", struct{ Schema, JournalSHA256 string }{"VMMaintenanceCredentialEvidenceV1", issuedEvidence.digest}) != nil {
					return refuse("credential record")
				}
			}
			workErr := work(session)
			session.mu.Lock()
			defer session.mu.Unlock()
			finished := session.finished && !session.failed
			finalOutcome = backupHash(journal.records[fmt.Sprintf("command-%06d-outcome", session.sequence)].data)
			if workErr != nil || !finished || sessionCtx.Err() != nil || !maintenanceJournalUnchanged(journal) || !h.current(clock().UTC()) {
				return errVMMaintenanceSession
			}
			return nil
		})
		if err != nil || callbacks.Load() != 1 || session == nil || callCtx.Err() != nil {
			// A session names its own refusal; before it exists, name the
			// connection.
			if session == nil {
				return refuse(refusalStage("session connection", err))
			}
			return errVMMaintenanceSession
		}
		if after == nil {
			return nil
		}
		// The stream wrapper has checked its credential and closed the transport.
		// Preserve that proof before switching to the continuously owned context.
		now := clock().UTC()
		session.mu.Lock()
		if session.failed || !session.finished || session.ctx.Err() == nil || now.Before(session.last) ||
			!now.Before(until) || !approval.ValidAt(now) || !h.current(now) ||
			!maintenanceJournalUnchanged(journal) || !session.credentialEvidenceUnchanged() || session.servicesStopped == nil || session.engineStopped == nil {
			session.mu.Unlock()
			return errVMMaintenanceSession
		}
		if journal.write("preparation-stream-closed", struct {
			Schema, ApprovalSHA256, FinalOutcomeSHA256          string
			ClosedAt, CredentialValidUntil, OperationValidUntil time.Time
		}{"VMMaintenancePreparationStreamClosedV1", approval.Scope().EnvelopeSHA256, finalOutcome, now, access.ExpiresAt, until}) != nil {
			session.mu.Unlock()
			return errVMMaintenanceSession
		}
		session.wire = nil
		session.ctx = callCtx
		session.last = now
		session.mu.Unlock()
		if err := after(session); err != nil {
			return err
		}
		session.mu.Lock()
		defer session.mu.Unlock()
		if session.failed || !session.finished || session.wire != nil || callCtx.Err() != nil ||
			!maintenanceJournalUnchanged(journal) || !h.current(clock().UTC()) {
			return errVMMaintenanceSession
		}
		return nil
	})
	now := clock().UTC()
	if err != nil || ctx.Err() != nil || journal == nil || now.Before(started) || !now.Before(until) || !h.current(now) || !approval.ValidAt(now) || !evidence.FreshAt(now) || !maintenanceJournalUnchanged(journal) {
		return fail()
	}
	receipt := struct {
		Schema, ApprovalSHA256, ReviewSHA256, IntentSHA256, ChallengeSHA256, FinalOutcomeSHA256, OwnerEvidenceSHA256 string
		Ownership                                                                                                    json.RawMessage
		CompletedAt                                                                                                  time.Time
	}{"OriginalVMMaintenanceHostSessionV1", approval.Scope().EnvelopeSHA256, h.digest, backupHash(journal.records["intent"].data), backupHash(journal.records["challenge"].data), finalOutcome, evidence.SHA256(), evidence.JSON(), now}
	if journal.write("session-completed", receipt) != nil || !maintenanceJournalUnchanged(journal) {
		return fail()
	}
	finished := clock().UTC()
	if ctx.Err() != nil || finished.Before(now) || !finished.Before(until) || !approval.ValidAt(finished) || !evidence.FreshAt(finished) || !h.current(finished) {
		return fail()
	}
	return bytes.Clone(journal.records["session-completed"].data), nil
}

func (c *ReadClient) duringOwnedOriginalVMMaintenanceSession(ctx context.Context, o OriginalVMMaintenanceOwnedInspectionOptions, credential *maintenanceHostCredential, work func(*maintenanceControllerSession) error) ([]byte, error) {
	return c.duringOwnedOriginalVMMaintenancePhases(ctx, o, credential, work, nil)
}

// duringOwnedOriginalVMMaintenancePhases runs the admission with credential
// supplying its host access, then the session with that same credential.
func (c *ReadClient) duringOwnedOriginalVMMaintenancePhases(ctx context.Context, o OriginalVMMaintenanceOwnedInspectionOptions, credential *maintenanceHostCredential, work, after func(*maintenanceControllerSession) error) ([]byte, error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || credential == nil {
		return nil, errVMMaintenanceSession
	}
	o.Admission.HostAccess = credential.hostAccess
	h, err := readOriginalVMMaintenanceHistory(o.Admission.Directory, o.Admission.Approval.PlanJSON(), c.clock().UTC())
	if err != nil {
		return nil, errVMMaintenanceSession
	}
	return duringOwnedOriginalVMMaintenancePhases(ctx, h, o.Admission.Approval, o.Owner, o.ControllerKey, credential, c.clock, maintenanceControllerReads{
		admission: func(ctx context.Context) ([]byte, error) {
			return c.InspectOriginalVMMaintenanceAdmission(ctx, o.Admission)
		},
		during: func(ctx context.Context, public ed25519.PublicKey, signed []byte, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
			access, _, issued := credential.current()
			if !issued {
				return errVMMaintenanceSession
			}
			return c.duringOriginalVMMaintenanceSession(ctx, h, access, public, signed, work)
		},
	}, work, after)
}
