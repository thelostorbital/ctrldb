// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// A verified start consumes provider authority into a single recovery attempt.
// The old short provider proofs establish this transition; subsequent fresh
// credential and recovery admissions do not extend or reuse those proofs.
// This capability cannot be reconstructed from its durable audit record.
type maintenanceRecoveryPhase struct {
	credentialEvidence       *maintenanceCredentialEvidence
	parent                   *maintenanceControllerSession
	owner                    *control.DeploymentOwnership
	digest                   string
	started, sealedAt, until time.Time
	consumed                 bool
	credentialPrepared       bool
	credential               *vmMaintenanceCredentialJournal
}

func (s *maintenanceControllerSession) beginRecoveryPhase(owner *control.DeploymentOwnership) (*maintenanceRecoveryPhase, error) {
	if s == nil {
		return nil, errVMMaintenanceSession
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (*maintenanceRecoveryPhase, error) {
		s.failed = true
		return nil, errVMMaintenanceSession
	}
	if owner == nil || owner != s.owner || !s.providerCurrent() || s.resumeAttempted ||
		s.history.review.Action != "restart" || s.powerStopped == nil || s.powerStarted == nil {
		return fail()
	}
	expected := instancePowerExpectation{s.history.basis.source.host, s.history.basis.source.boot, s.history.basis.source.data, s.history.review.MachineType}
	if !s.powerStarted.current(expected, "start", s.last) {
		return fail()
	}
	var final struct {
		Schema, CommandIntentSHA256 string
		Succeeded                   bool
		RecordedAt                  time.Time
	}
	raw := s.journal.records[fmt.Sprintf("command-%06d-outcome", s.sequence)].data
	if !canonicalGrowthRecord(raw, &final) || final.Schema != "VMMaintenanceHostCommandOutcomeV1" || !final.Succeeded ||
		!maintenanceTimeBetween(final.RecordedAt, time.Time{}, s.last) {
		return fail()
	}
	if _, err := owner.Observe(s.ctx); err != nil || !s.providerCurrent() || !s.powerStarted.current(expected, "start", s.last) {
		return fail()
	}
	if s.journal.write("recovery-phase", struct {
		Schema, StopOutcomeSHA256, StartOutcomeSHA256, FinishedHostSHA256 string
		EnteredAt, ValidUntil                                             time.Time
	}{"OriginalVMMaintenanceRecoveryPhaseV1", backupHash(s.journal.records["provider-stop-outcome"].data),
		backupHash(s.journal.records["provider-start-outcome"].data), backupHash(raw), s.last, s.until}) != nil ||
		!s.providerCurrent() || !s.powerStarted.current(expected, "start", s.last) {
		return fail()
	}
	phase := &maintenanceRecoveryPhase{parent: s, owner: owner, digest: maintenanceJournalDigest(s.journal),
		started: s.last, sealedAt: final.RecordedAt, until: s.until}
	s.recoveryPhase = phase
	if !phase.currentLocked() {
		return fail()
	}
	return phase, nil
}

// The caller holds the parent mutex. The outer ownership monitor cancels the
// parent context on lease loss and revokes the parent when its callback exits.
func (p *maintenanceRecoveryPhase) currentLocked() bool {
	if p == nil || p.parent == nil || p.owner == nil || p.consumed {
		return false
	}
	s := p.parent
	if s.failed || !s.finished || s.resumeAttempted || s.recoveryPhase != p || s.owner != p.owner ||
		s.ctx == nil || s.ctx.Err() != nil || s.clock == nil || s.history == nil {
		return false
	}
	now := s.clock().UTC()
	ok := !now.Before(s.last) && !now.Before(p.started) && now.Before(p.until) && now.Before(s.until) &&
		s.approval.ValidAt(now) && s.history.current(now) && s.credentialEvidenceUnchanged() && maintenanceNonzeroHash(p.digest) &&
		maintenanceJournalDigest(s.journal) == p.digest
	s.last = now
	return ok
}
