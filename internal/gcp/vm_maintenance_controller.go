// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

type maintenanceControllerReads struct {
	admission func(context.Context) ([]byte, error)
	during    func(context.Context, ed25519.PublicKey, []byte, func(context.Context, *hosttransport.MaintenanceSession) error) error
}

// This internal controller boundary supplies ownership, authentication and
// forensic ordering. work must supply the concrete recovery/provider checks and
// semantic receipt validators for every stage. There is no public execution
// entrypoint until that coordinator and VM/resume lifecycle are complete.
func duringOwnedOriginalVMMaintenanceSession(ctx context.Context, h *originalVMMaintenanceHistory, approval control.DeploymentApproval, owner *control.DeploymentOwnership, key ed25519.PrivateKey, access hosttransport.Request, clock func() time.Time, reads maintenanceControllerReads, work func(*maintenanceControllerSession) error) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errVMMaintenanceSession }
	if ctx == nil || ctx.Err() != nil || h == nil || owner == nil || clock == nil || work == nil || reads.admission == nil || reads.during == nil || len(key) != ed25519.PrivateKeySize || !bytes.Equal(key, ed25519.NewKeyFromSeed(key.Seed())) {
		return fail()
	}
	key = ed25519.PrivateKey(bytes.Clone(key))
	defer clear(key)
	public := key.Public().(ed25519.PublicKey)
	started := clock().UTC()
	if !h.current(started) || !h.review.PITREnabled || !approval.ValidAt(started) || backupHash(approval.PlanJSON()) != h.digest || backupHash(public) != h.basis.boot.grant.SessionKeySHA256() || !originalMaintenanceAccessMatches(h.basis, access, started, 30*time.Minute) {
		return fail()
	}
	until := access.ExpiresAt
	for _, bound := range []time.Time{approval.ValidUntil(), h.basis.recovery.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	var journal *deploymentWriteJournalFiles
	var finalOutcome string
	evidence, err := control.DuringVMMaintenanceStage(ctx, owner, approval, until, func(callCtx context.Context) error {
		provider, err := reads.admission(callCtx)
		var admission struct {
			Schema, ApprovalSHA256, ReviewSHA256, ServiceEvidenceSHA256 string
			ValidUntil                                                  time.Time
		}
		if err != nil || json.Unmarshal(provider, &admission) != nil || admission.Schema != "OriginalVMMaintenanceAdmissionV1" || admission.ApprovalSHA256 != approval.Scope().EnvelopeSHA256 || admission.ReviewSHA256 != h.digest || admission.ServiceEvidenceSHA256 != h.review.ServiceEvidenceSHA256 || !clock().UTC().Before(admission.ValidUntil) || !h.current(clock().UTC()) {
			return errVMMaintenanceSession
		}
		signed, err := owner.SignedVMMaintenanceHostRequest(callCtx, approval, key, h.basis.boot.grant.SessionKeySHA256())
		var envelope hostoperation.MaintenanceEnvelope
		var request hostoperation.MaintenanceRequest
		if err != nil || !canonicalGrowthRecord(signed, &envelope) || !canonicalGrowthRecord(envelope.Request, &request) || !clock().UTC().Before(admission.ValidUntil) {
			return errVMMaintenanceSession
		}
		parsed, err := hostoperation.ParseMaintenanceRequest(envelope.Request, clock().UTC())
		if err != nil {
			return errVMMaintenanceSession
		}
		journal, err = prepareMaintenanceCommandJournal(h.basis.source.directory, approval, signed, provider, clock().UTC(), until)
		if err != nil {
			return errVMMaintenanceSession
		}
		return reads.during(callCtx, public, signed, func(sessionCtx context.Context, wire *hosttransport.MaintenanceSession) error {
			defer func() { _ = wire.Close() }()
			challenge, err := wire.Challenge()
			now := clock().UTC()
			if err != nil || sessionCtx.Err() != nil || now.Before(started) || !now.Before(admission.ValidUntil) || !h.current(now) || !maintenanceJournalUnchanged(journal) || journal.write("challenge", challenge) != nil {
				return errVMMaintenanceSession
			}
			session := &maintenanceControllerSession{history: h, request: parsed, ctx: sessionCtx, wire: wire, journal: journal, approval: approval, key: key, clock: clock, until: until, requestUntil: request.ValidUntil, admissionUntil: admission.ValidUntil, last: now}
			workErr := work(session)
			session.mu.Lock()
			defer session.mu.Unlock()
			finished := session.finished && !session.failed
			finalOutcome = backupHash(journal.records[fmt.Sprintf("command-%06d-outcome", session.sequence)].data)
			session.failed = true
			if workErr != nil || !finished || sessionCtx.Err() != nil || !maintenanceJournalUnchanged(journal) || !h.current(clock().UTC()) {
				return errVMMaintenanceSession
			}
			return nil
		})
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

func (c *ReadClient) duringOwnedOriginalVMMaintenanceSession(ctx context.Context, o OriginalVMMaintenanceOwnedInspectionOptions, access hosttransport.Request, work func(*maintenanceControllerSession) error) ([]byte, error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return nil, errVMMaintenanceSession
	}
	h, err := readOriginalVMMaintenanceHistory(o.Admission.Directory, o.Admission.Approval.PlanJSON(), c.clock().UTC())
	if err != nil {
		return nil, errVMMaintenanceSession
	}
	return duringOwnedOriginalVMMaintenanceSession(ctx, h, o.Admission.Approval, o.Owner, o.ControllerKey, access, c.clock, maintenanceControllerReads{
		admission: func(ctx context.Context) ([]byte, error) {
			return c.InspectOriginalVMMaintenanceAdmission(ctx, o.Admission)
		},
		during: func(ctx context.Context, public ed25519.PublicKey, signed []byte, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
			return c.duringOriginalVMMaintenanceSession(ctx, h, access, public, signed, work)
		},
	}, work)
}
