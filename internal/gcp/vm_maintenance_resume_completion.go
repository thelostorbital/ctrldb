// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

func validMaintenanceCompletionRecovery(r hostoperation.MaintenanceResumeCompletionRecovery,
	health hostoperation.MaintenanceRecoveredHealth, input hostoperation.PITRVerificationInput,
	prior hostoperation.PITRByteVerification, priorRoute vmmaintenance.RouteBytes,
	b maintenanceResumeRecoveryBinding, now time.Time) bool {
	raw, err := json.Marshal(health)
	if err != nil || r.Schema != "HostMaintenanceResumeCompletionRecoveryV1" || r.OperationID != health.OperationID ||
		r.BootID != health.BootID || r.RequestSHA256 != b.request || !maintenanceNonzeroHash(b.request) ||
		r.HealthSHA256 != backupHash(raw) || !iamValidUTC(health.RecordedAt) || now.Before(health.RecordedAt) ||
		input.Window != health.Window || input.Bridge != health.Bridge ||
		!validMaintenanceRecoveryEvidence(r.PITR, r.Route, r.Boundary, input, health.RecordedAt, b, now) {
		return false
	}
	pitr := r.PITR
	pitr.InputSHA256, pitr.ObservedAt, pitr.VerifiedAt, pitr.ValidUntil = prior.InputSHA256, prior.ObservedAt, prior.VerifiedAt, prior.ValidUntil
	return pitr == prior && r.Route.Objects >= priorRoute.Objects && r.Route.DownloadedBytes >= priorRoute.DownloadedBytes
}

func (s *maintenanceResumeController) validCompletionRecovery(r hostoperation.MaintenanceResumeCompletionRecovery, now time.Time) bool {
	p := s.parent
	if p == nil || s.health == nil || s.recovered == nil || s.pitr == nil || p.pitrBytes == nil || p.routeBytes == nil ||
		!validMaintenanceRecoveredHealth(*s.recovered, *s.health, *s.pitr, s.recovered.RequestSHA256,
			s.recovered.Health.ObservedAt, s.recovered.RecordedAt) {
		return false
	}
	input := hostoperation.PITRVerificationInput{Completed: s.health.RecoveryInput.Completed, Window: s.recovered.Window, Bridge: s.recovered.Bridge}
	target := p.history.basis.recovery.storageTarget(p.history.basis.source)
	return validMaintenanceCompletionRecovery(r, *s.recovered, input, *p.pitrBytes, *p.routeBytes, maintenanceResumeRecoveryBinding{
		s.request.SHA256(), p.history.digest, p.approval.Scope().EnvelopeSHA256, p.history.review.RecoverySHA256,
		target.Bucket, target.Prefix, p.history.review.ValidUntil,
	}, now)
}

func (s *maintenanceResumeController) refuse() error {
	if s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.failed = true
		if s.wire != nil {
			_ = s.wire.Close()
		}
	}
	return errVMMaintenanceSession
}

func (s *maintenanceResumeController) verifyCompletionRecovery(c *ReadClient, owner *control.DeploymentOwnership, running, retained []byte, maxBytes int64) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	// fail runs with the mutex held.
	fail := func() error {
		s.failed = true
		if s.wire != nil {
			_ = s.wire.Close()
		}
		return errVMMaintenanceSession
	}
	s.mu.Lock()
	if owner == nil || !s.current() || s.recovered == nil || s.health == nil || s.pitr == nil || s.completionRecovery != nil {
		defer s.mu.Unlock()
		return fail()
	}
	input := hostoperation.PITRVerificationInput{Completed: s.health.RecoveryInput.Completed, Window: s.recovered.Window, Bridge: s.recovered.Bridge}
	recovered := s.recovered
	s.mu.Unlock()
	// The signed host request is renewed while the provider reads run.
	var evidence maintenanceResumeEvidence
	err := whileRenewingRequest(func() error { return s.refreshRestartIfNeeded(owner) }, func() (err error) {
		evidence, err = s.readRecoveryEvidence(c, input, running, retained, maxBytes, func() error { return s.catchUpDRCopy(c) })
		return err
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || s.recovered != recovered || s.completionRecovery != nil {
		return fail()
	}
	raw, err := json.Marshal(s.recovered)
	r := hostoperation.MaintenanceResumeCompletionRecovery{Schema: "HostMaintenanceResumeCompletionRecoveryV1",
		OperationID: s.recovered.OperationID, BootID: s.recovered.BootID, RequestSHA256: s.request.SHA256(), HealthSHA256: backupHash(raw),
		PITR: evidence.pitr, Route: evidence.route, Boundary: evidence.boundary}
	if err != nil || !s.validCompletionRecovery(r, s.parent.clock().UTC()) ||
		s.journal.write("completion-recovery-proof", r) != nil || !s.current() {
		return fail()
	}
	s.completionRecovery = &r
	return nil
}

func validMaintenanceCompletionHealth(r hostoperation.MaintenanceResumeCompletionHealth,
	proof hostoperation.MaintenanceResumeCompletionRecovery, prior hostoperation.MaintenanceResumeHealth,
	recovered hostoperation.MaintenanceRecoveredHealth, resumed hostmongo.PBMPITRMaintenanceState,
	request string, started, now time.Time) bool {
	atLeast := func(a, b hostmongo.Timestamp) bool {
		return a.Seconds > b.Seconds || a.Seconds == b.Seconds && a.Increment >= b.Increment
	}
	return r.Schema == "HostMaintenanceResumeCompletionHealthV1" && r.Recovery == proof &&
		validMaintenanceRecoveredHealth(r.Health, prior, resumed, request, started, now) &&
		r.Health.PITROutcomeSHA256 == recovered.PITROutcomeSHA256 &&
		!r.Health.Health.ObservedAt.Before(proof.Boundary.CompletedAt) &&
		!r.Health.RecordedAt.Before(recovered.RecordedAt) &&
		maintenanceTimeBetween(r.RecordedAt, r.Health.RecordedAt, now) &&
		atLeast(r.Health.Window.End, recovered.Window.End) && atLeast(r.Health.Window.ClusterTime, recovered.Window.ClusterTime) &&
		r.Health.Window.Chunks >= recovered.Window.Chunks && r.Health.Window.Bytes >= recovered.Window.Bytes
}

func (s *maintenanceResumeController) observeCompletionHealth(until time.Time) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	s.mu.Lock()
	if !s.current() || s.completionRecovery == nil || s.completionHealth != nil || !s.validCompletionRecovery(*s.completionRecovery, s.last) {
		s.mu.Unlock()
		return s.refuse()
	}
	proof := *s.completionRecovery
	raw, err := json.Marshal(proof)
	s.mu.Unlock()
	if err != nil {
		return s.refuse()
	}
	_, err = s.exchange("resume-completion-health", raw, until, func(_ context.Context, result hostoperation.MaintenanceCommandResult) error {
		var receipt hostoperation.MaintenanceResumeCompletionHealth
		if s.completionHealth != nil || !canonicalGrowthRecord(result.Receipt, &receipt) ||
			!s.validCompletionRecovery(proof, result.CompletedAt) || !s.validCompletionRecovery(proof, s.parent.clock().UTC()) ||
			!validMaintenanceCompletionHealth(receipt, proof, *s.health, *s.recovered, *s.pitr, s.request.SHA256(), s.commandStarted, result.CompletedAt) ||
			!validMaintenanceCompletionHealth(receipt, proof, *s.health, *s.recovered, *s.pitr, s.request.SHA256(), s.commandStarted, s.parent.clock().UTC()) {
			return errVMMaintenanceSession
		}
		s.completionHealth = &receipt
		return nil
	})
	return err
}

// Fresh final health and the provider proof remain prerequisites through boot,
// seal and protocol finish. Neither a prior valid sample nor a hash renews them.
func (s *maintenanceResumeController) currentCompletion(now time.Time) bool {
	return s.completionHealth != nil && s.completionRecovery != nil && s.health != nil && s.recovered != nil && s.pitr != nil &&
		s.validCompletionRecovery(*s.completionRecovery, now) &&
		validMaintenanceCompletionHealth(*s.completionHealth, *s.completionRecovery, *s.health, *s.recovered, *s.pitr,
			s.request.SHA256(), s.completionHealth.Health.Health.ObservedAt, now)
}

func validMaintenanceCompletedBoot(r hostoperation.BootStartResult, engine hostoperation.MaintenanceEngineResumed,
	health hostoperation.MaintenanceResumeCompletionHealth, started, now time.Time) bool {
	return r.Schema == "HostBootStartResultV1" && r.BootID == engine.BootID && r.AuthorizationSHA256 == engine.AuthorizationSHA256 &&
		r.EngineSHA256 == engine.EngineSHA256 && slices.Equal(r.Loaded, engine.Loaded) && slices.Equal(r.Started, engine.Started) &&
		r.Health == health.Health.Health && maintenanceTimeBetween(r.CompletedAt, started, now) &&
		!r.CompletedAt.Before(health.RecordedAt)
}

func (s *maintenanceResumeController) completeBoot(until time.Time) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	s.mu.Lock()
	valid := s.current() && s.bootCompleted == nil && s.engine != nil && s.currentCompletion(s.last)
	s.mu.Unlock()
	if !valid {
		return s.refuse()
	}
	_, err := s.exchange("resume-complete-boot", nil, until, func(_ context.Context, result hostoperation.MaintenanceCommandResult) error {
		var boot hostoperation.BootStartResult
		if s.bootCompleted != nil || s.engine == nil || !s.currentCompletion(result.CompletedAt) ||
			!s.currentCompletion(s.parent.clock().UTC()) || !canonicalGrowthRecord(result.Receipt, &boot) ||
			!validMaintenanceCompletedBoot(boot, *s.engine, *s.completionHealth, s.commandStarted, result.CompletedAt) ||
			!validMaintenanceCompletedBoot(boot, *s.engine, *s.completionHealth, s.commandStarted, s.parent.clock().UTC()) {
			return errVMMaintenanceSession
		}
		s.bootCompleted = &boot
		return nil
	})
	return err
}

func validMaintenanceResumeCompleted(r hostoperation.MaintenanceResumeCompleted, begun hostoperation.MaintenanceResumeBegun,
	boot hostoperation.BootStartResult, recovered hostoperation.MaintenanceRecoveredHealth, refreshes []string,
	request string, started, now time.Time) bool {
	left, err := json.Marshal(r.Boot)
	right, other := json.Marshal(boot)
	if err != nil || other != nil || !bytes.Equal(left, right) || r.Schema != "HostMaintenanceResumeCompletedV1" ||
		r.OperationID != begun.OperationID || r.BootID != begun.BootID || r.RequestSHA256 != request ||
		!maintenanceNonzeroHash(request) || r.StopSealSHA256 != begun.StopSealSHA256 ||
		!maintenanceNonzeroHash(r.BootJournalSHA256) || !maintenanceTimeBetween(r.RecordedAt, started, now) ||
		r.RecordedAt.Before(boot.CompletedAt) || len(refreshes) > 64 || len(r.Records) != 13+len(refreshes) {
		return false
	}
	for index, step := range []string{"intent", "engine-completed", "mongo-intent", "mongo-acknowledged", "mongo-started",
		"pbm-intent", "pbm-acknowledged", "pbm-started", "health", "pitr-intent", "pitr-completed", "recovered-health", "completion-health"} {
		if !maintenanceNonzeroHash(r.Records[fmt.Sprintf("%02d-%s.json", index, step)]) {
			return false
		}
	}
	for index, hash := range refreshes {
		if !maintenanceNonzeroHash(hash) || r.Records[fmt.Sprintf("request-refresh.%03d.json", index+1)] != hash {
			return false
		}
	}
	return r.Records["00-intent.json"] == begun.IntentSHA256 && r.Records["10-pitr-completed.json"] == recovered.PITROutcomeSHA256
}

func (s *maintenanceResumeController) complete(until time.Time) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	s.mu.Lock()
	valid := s.current() && s.completed == nil && s.begun != nil && s.bootCompleted != nil && s.currentCompletion(s.last)
	s.mu.Unlock()
	if !valid {
		return s.refuse()
	}
	_, err := s.exchange("resume-complete", nil, until, func(_ context.Context, result hostoperation.MaintenanceCommandResult) error {
		var receipt hostoperation.MaintenanceResumeCompleted
		if s.completed != nil || s.begun == nil || s.bootCompleted == nil || !s.currentCompletion(result.CompletedAt) ||
			!s.currentCompletion(s.parent.clock().UTC()) || !canonicalGrowthRecord(result.Receipt, &receipt) ||
			!validMaintenanceResumeCompleted(receipt, *s.begun, *s.bootCompleted, *s.recovered, s.refreshDigests, s.request.SHA256(), s.commandStarted, result.CompletedAt) ||
			!validMaintenanceResumeCompleted(receipt, *s.begun, *s.bootCompleted, *s.recovered, s.refreshDigests, s.request.SHA256(), s.commandStarted, s.parent.clock().UTC()) {
			return errVMMaintenanceSession
		}
		s.completed, s.terminalValidated = &receipt, true
		return nil
	})
	return err
}

func (s *maintenanceResumeController) finish(until time.Time) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	s.mu.Lock()
	valid := s.current() && s.completed != nil && s.terminalValidated && s.currentCompletion(s.last)
	s.mu.Unlock()
	if !valid {
		return s.refuse()
	}
	if _, err := s.exchange("finish", nil, until, nil); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := json.Marshal(s.completed)
	if err != nil || s.failed || !s.finished || s.ctx.Err() != nil || !s.currentCompletion(s.parent.clock().UTC()) ||
		!maintenanceJournalUnchanged(s.journal) || maintenanceJournalDigest(s.parent.journal) != s.preparationDigest ||
		s.journal.write("completed", struct {
			Schema, PreparationJournalSHA256, CompletionSHA256 string
			Sequence                                           uint64
			CompletedAt                                        time.Time
		}{"VMMaintenanceResumeControllerCompletedV1", s.preparationDigest, backupHash(raw), s.sequence, s.parent.clock().UTC()}) != nil ||
		!maintenanceJournalUnchanged(s.journal) {
		s.failed = true
		return errVMMaintenanceSession
	}
	s.controllerCompleted = true
	return nil
}
