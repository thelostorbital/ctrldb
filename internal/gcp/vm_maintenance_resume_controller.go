// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

// This child exists only inside the continuous ownership callback, after its
// verified provider stop/start. Files can attest history but cannot recreate it.
type maintenanceResumeController struct {
	mu                                  sync.Mutex
	renewal                             sync.Mutex // one request renewal at a time
	parent                              *maintenanceControllerSession
	ctx                                 context.Context
	wire                                *hosttransport.MaintenanceSession
	journal                             *deploymentWriteJournalFiles
	request                             hostoperation.ParsedMaintenanceRequest
	requestUntil, until, last           time.Time
	commandStarted                      time.Time
	preparationDigest                   string
	sequence                            uint64
	failed, finished, terminalValidated bool
	controllerCompleted                 bool
	begun                               *hostoperation.MaintenanceResumeBegun
	engine                              *hostoperation.MaintenanceEngineResumed
	services                            *[2]hostdocker.ServiceResumedReceipt
	health                              *hostoperation.MaintenanceResumeHealth
	recovery                            *hostoperation.MaintenanceResumeRecovery
	pitr                                *hostmongo.PBMPITRMaintenanceState
	recovered                           *hostoperation.MaintenanceRecoveredHealth
	recoveredProbes                     int
	completionRecovery                  *hostoperation.MaintenanceResumeCompletionRecovery
	completionHealth                    *hostoperation.MaintenanceResumeCompletionHealth
	bootCompleted                       *hostoperation.BootStartResult
	completed                           *hostoperation.MaintenanceResumeCompleted
	refreshDigests                      []string
}

type maintenanceResumeDuring func(context.Context, ed25519.PublicKey, []byte, func(context.Context, *hosttransport.MaintenanceSession) error) error

// Admission is single-attempt and remains inside the same live owner callback.
// A new host request may replace the old short request only if the predecessor
// cloud lease is still continuous. No detached journal can enter this method.
func (s *maintenanceControllerSession) duringRecovery(owner *control.DeploymentOwnership, access hosttransport.Request,
	during maintenanceResumeDuring, work func(*maintenanceResumeController) error) error {
	phase, err := s.beginRecoveryPhase(owner)
	if err != nil {
		return err
	}
	return phase.duringRecovery(access, during, work)
}

func (phase *maintenanceRecoveryPhase) duringRecovery(access hosttransport.Request,
	during maintenanceResumeDuring, work func(*maintenanceResumeController) error) error {
	if phase == nil || phase.parent == nil {
		return errVMMaintenanceSession
	}
	s, owner := phase.parent, phase.owner
	fail := func() error { s.mu.Lock(); s.failed = true; s.mu.Unlock(); return errVMMaintenanceSession }
	s.mu.Lock()
	if during == nil || work == nil || !phase.currentLocked() ||
		phase.credentialPrepared && (phase.credentialEvidence == nil || !phase.credentialEvidence.admits(s.history, s.approval, access, s.last)) ||
		!originalMaintenanceAccessMatches(s.history.basis, access, s.last, vmmaintenance.MaxRestartDuration) {
		s.mu.Unlock()
		return fail()
	}
	phase.consumed = true
	s.resumeAttempted = true
	previous := s.request
	// The recovery stream may outlive its login certificate, which must be
	// valid when the stream opens (owner decision 2026-12-05).
	until := s.until
	s.mu.Unlock()
	signed, err := owner.SignedVMMaintenanceHostRequest(s.ctx, s.approval, s.key, s.history.basis.boot.grant.SessionKeySHA256())
	var envelope hostoperation.MaintenanceEnvelope
	var request hostoperation.MaintenanceRequest
	if err != nil || !canonicalGrowthRecord(signed, &envelope) || !canonicalGrowthRecord(envelope.Request, &request) ||
		!ed25519.Verify(s.public, hostoperation.MaintenanceSigningBytes(envelope.Request), envelope.Signature) {
		return fail()
	}
	parsed, err := hostoperation.ParseMaintenanceRequest(envelope.Request, s.clock().UTC())
	if err != nil || !previous.CanResume(parsed, phase.sealedAt, s.clock().UTC()) {
		return fail()
	}
	preparationDigest := maintenanceJournalDigest(s.journal)
	journal, err := prepareMaintenanceResumeJournal(s, signed, s.clock().UTC(), until)
	if err != nil || maintenanceJournalDigest(s.journal) != preparationDigest {
		return fail()
	}
	var callbacks atomic.Int32
	var completed atomic.Bool
	err = during(s.ctx, s.public, bytes.Clone(signed), func(ctx context.Context, wire *hosttransport.MaintenanceSession) error {
		if callbacks.Add(1) != 1 || wire == nil {
			if wire != nil {
				_ = wire.Close()
			}
			return errVMMaintenanceSession
		}
		defer func() { _ = wire.Close() }()
		child := &maintenanceResumeController{parent: s, ctx: ctx, wire: wire, journal: journal, request: parsed,
			requestUntil: request.ValidUntil, until: until, last: s.clock().UTC(), preparationDigest: preparationDigest}
		defer func() { child.mu.Lock(); child.failed = true; child.mu.Unlock() }()
		challenge, err := wire.Challenge()
		if err != nil || challenge.Schema != "HostMaintenanceResumeChallengeV1" || challenge.RequestSHA256 != parsed.SHA256() ||
			challenge.OperationID != s.history.review.OperationID || !previous.CanResume(parsed, phase.sealedAt, s.clock().UTC()) ||
			!child.current() || journal.write("challenge", challenge) != nil || !child.current() {
			return errVMMaintenanceSession
		}
		if err := work(child); err != nil {
			return errVMMaintenanceSession
		}
		child.mu.Lock()
		defer child.mu.Unlock()
		now := s.clock().UTC()
		if child.failed || !child.finished || !child.terminalValidated || !child.controllerCompleted ||
			ctx.Err() != nil || !now.Before(child.until) || !now.Before(child.requestUntil) ||
			!s.approval.ValidAt(now) || !s.history.current(now) || !child.currentCompletion(now) ||
			!maintenanceJournalUnchanged(journal) {
			return errVMMaintenanceSession
		}
		completed.Store(true)
		return nil
	})
	if err != nil || callbacks.Load() != 1 || !completed.Load() || s.ctx.Err() != nil ||
		!maintenanceJournalUnchanged(journal) || maintenanceJournalDigest(s.journal) != preparationDigest {
		return fail()
	}
	return nil
}

// Caller owns the child's mutex. The parent remains a consumed preparation
// protocol, not a fresh effect authority; only its live outer guard is retained.
func (s *maintenanceResumeController) current() bool {
	if s == nil || s.failed || s.finished || s.parent == nil || s.ctx == nil || s.ctx.Err() != nil || s.wire == nil || s.journal == nil {
		return false
	}
	p := s.parent
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed || !p.finished || !p.resumeAttempted || p.ctx == nil || p.ctx.Err() != nil || p.clock == nil ||
		p.powerStarted == nil || p.servicesStopped == nil || p.engineStopped == nil || p.key == nil || len(p.public) != ed25519.PublicKeySize {
		return false
	}
	now := p.clock().UTC()
	ok := !now.Before(s.last) && now.Before(s.until) && now.Before(s.requestUntil) &&
		p.approval.ValidAt(now) && p.history.current(now) && p.credentialEvidenceUnchanged() && maintenanceNonzeroHash(s.preparationDigest) &&
		maintenanceJournalDigest(p.journal) == s.preparationDigest && maintenanceJournalUnchanged(s.journal)
	s.last = now
	return ok
}

func (s *maintenanceResumeController) begin(until time.Time) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	_, err := s.exchange("resume-begin", nil, until, func(_ context.Context, r hostoperation.MaintenanceCommandResult) error {
		var begun hostoperation.MaintenanceResumeBegun
		p := s.parent
		if s.begun != nil || !canonicalGrowthRecord(r.Receipt, &begun) ||
			!validMaintenanceResumeBegun(begun, p.history.review.OperationID, s.request.SHA256(), p.history.basis.boot.grant.SHA256()) {
			return errVMMaintenanceSession
		}
		s.begun = &begun
		return nil
	})
	return err
}

func (s *maintenanceResumeController) startEngine(until time.Time) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	_, err := s.exchange("resume-engine", nil, until, func(_ context.Context, r hostoperation.MaintenanceCommandResult) error {
		p := s.parent
		c := p.history.basis.boot.grant.Configuration()
		layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
		if err != nil || s.begun == nil || s.engine != nil {
			return errVMMaintenanceSession
		}
		files, err := host.RenderEngine(layout)
		var receipt hostoperation.MaintenanceEngineResumed
		if err != nil || files.SHA256() != c.EngineSHA256 ||
			!canonicalGrowthRecord(r.Receipt, &receipt) ||
			!validMaintenanceEngineResumed(receipt, *s.begun, files, *p.engineStopped, s.commandStarted, r.CompletedAt, until) ||
			!validMaintenanceEngineResumed(receipt, *s.begun, files, *p.engineStopped, s.commandStarted, p.clock().UTC(), until) {
			return errVMMaintenanceSession
		}
		s.engine = &receipt
		return nil
	})
	return err
}

func (s *maintenanceResumeController) resumeServices(until time.Time) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	_, err := s.exchange("resume-services", nil, until, func(_ context.Context, r hostoperation.MaintenanceCommandResult) error {
		var receipts [2]hostdocker.ServiceResumedReceipt
		if s.engine == nil || s.services != nil || !canonicalGrowthRecord(r.Receipt, &receipts) ||
			!validMaintenanceServicesResumed(receipts, *s.engine, *s.parent.servicesStopped, s.commandStarted, r.CompletedAt, s.requestUntil) ||
			!validMaintenanceServicesResumed(receipts, *s.engine, *s.parent.servicesStopped, s.commandStarted, s.parent.clock().UTC(), s.requestUntil) {
			return errVMMaintenanceSession
		}
		s.services = &receipts
		return nil
	})
	return err
}
