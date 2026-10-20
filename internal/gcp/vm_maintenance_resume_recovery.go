// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

type maintenanceResumeRecoveryBinding struct {
	request, history, approval, recovery, bucket, prefix string
	reviewUntil                                          time.Time
}

func validMaintenanceResumeRecovery(r hostoperation.MaintenanceResumeRecovery, health hostoperation.MaintenanceResumeHealth,
	prior hostoperation.PITRByteVerification, priorRoute vmmaintenance.RouteBytes, b maintenanceResumeRecoveryBinding, now time.Time) bool {
	raw, err := json.Marshal(health)
	pitr, route := r.PITR, r.Route
	if err != nil || !iamValidUTC(now) || !iamValidUTC(health.RecordedAt) ||
		now.Before(health.RecordedAt) || now.Sub(health.RecordedAt) > hostoperation.MaintenanceRequestLifetime ||
		r.Schema != "HostMaintenanceResumeRecoveryV1" || r.OperationID != health.OperationID || r.BootID != health.BootID ||
		r.RequestSHA256 != b.request || !maintenanceNonzeroHash(b.request) || r.HealthSHA256 != backupHash(raw) ||
		!validMaintenanceRecoveryEvidence(r.PITR, r.Route, r.Boundary, health.RecoveryInput, health.RecordedAt, b, now) {
		return false
	}
	pitr.InputSHA256, pitr.ObservedAt, pitr.VerifiedAt, pitr.ValidUntil = prior.InputSHA256, prior.ObservedAt, prior.VerifiedAt, prior.ValidUntil
	return pitr == prior && route.SelectedPairsSHA256 == priorRoute.SelectedPairsSHA256 &&
		route.VerifiedPairsSHA256 == priorRoute.VerifiedPairsSHA256 && route.Objects == priorRoute.Objects &&
		route.DownloadedBytes == priorRoute.DownloadedBytes
}

func validMaintenanceRecoveryEvidence(pitr hostoperation.PITRByteVerification, route vmmaintenance.RouteBytes,
	boundary vmmaintenance.ProviderBoundary, input hostoperation.PITRVerificationInput, healthAt time.Time,
	b maintenanceResumeRecoveryBinding, now time.Time) bool {
	pitrRaw, err := json.Marshal(pitr)
	if err != nil || !pitr.Matches(input, now) || pitr.ObservedAt.Before(healthAt) || pitr.ObservedAt.Before(input.Bridge.ObservedAt) ||
		pitr.Bucket != b.bucket || pitr.Object != b.prefix+input.Bridge.File ||
		!route.Matches(b.history, input.SHA256(), backupHash(pitrRaw), now) ||
		route.ObservedAt.Before(pitr.VerifiedAt) || route.ValidUntil.After(pitr.ValidUntil) ||
		!iamValidUTC(b.reviewUntil) || route.ValidUntil.After(b.reviewUntil) ||
		input.Window.Chunks < 1 || route.Objects-3 < input.Window.Chunks ||
		!boundary.Matches(b.history, b.approval, b.recovery, now) || boundary.ObservedAt.Before(route.CompletedAt) {
		return false
	}
	return true
}

// Caller holds the child mutex. Only already retained, authenticated health and
// preparation receipts can supply these bindings.
func (s *maintenanceResumeController) validRecovery(r hostoperation.MaintenanceResumeRecovery, now time.Time) bool {
	p := s.parent
	if s.health == nil || p == nil || p.pitrBytes == nil || p.routeBytes == nil {
		return false
	}
	target := p.history.basis.recovery.storageTarget(p.history.basis.source)
	return validMaintenanceResumeRecovery(r, *s.health, *p.pitrBytes, *p.routeBytes, maintenanceResumeRecoveryBinding{
		s.request.SHA256(), p.history.digest, p.approval.Scope().EnvelopeSHA256, p.history.review.RecoverySHA256,
		target.Bucket, target.Prefix, p.history.review.ValidUntil,
	}, now)
}

// This method performs the concrete reads itself. A caller cannot install a
// detached proof as recovery authority. The live owner remains held throughout.
func (s *maintenanceResumeController) verifyRecovery(c *ReadClient, running, retained []byte, maxBytes int64) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() error {
		s.failed = true
		if s.wire != nil {
			_ = s.wire.Close()
		}
		return errVMMaintenanceSession
	}
	if c == nil || c.clock == nil || c.boundary == nil || !s.current() || s.health == nil ||
		s.recovery != nil || s.pitr != nil || maxBytes <= 0 || maxBytes > 1<<40 {
		return fail()
	}
	p, input := s.parent, s.health.RecoveryInput
	if input.Bridge.Size <= 0 || input.Bridge.Size >= maxBytes || p.pitrBytes == nil || p.routeBytes == nil {
		return fail()
	}
	evidence, err := s.readRecoveryEvidence(c, input, running, retained, maxBytes)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(s.health)
	r := hostoperation.MaintenanceResumeRecovery{Schema: "HostMaintenanceResumeRecoveryV1", OperationID: p.history.review.OperationID,
		BootID: s.health.BootID, RequestSHA256: s.request.SHA256(), HealthSHA256: backupHash(raw),
		PITR: evidence.pitr, Route: evidence.route, Boundary: evidence.boundary}
	if err != nil || !s.validRecovery(r, p.clock().UTC()) || s.journal.write("recovery-proof", r) != nil || !s.current() {
		return fail()
	}
	s.recovery = &r
	return nil
}

type maintenanceResumeEvidence struct {
	pitr     hostoperation.PITRByteVerification
	route    vmmaintenance.RouteBytes
	boundary vmmaintenance.ProviderBoundary
}

// Caller holds the mutex and consumes the session on error. Both recovery
// stages use the same concrete SDK reads, each with its own authenticated input.
func (s *maintenanceResumeController) readRecoveryEvidence(c *ReadClient, input hostoperation.PITRVerificationInput,
	running, retained []byte, maxBytes int64) (maintenanceResumeEvidence, error) {
	fail := func() (maintenanceResumeEvidence, error) { return maintenanceResumeEvidence{}, errVMMaintenanceSession }
	if c == nil || c.clock == nil || c.boundary == nil || !s.current() ||
		maxBytes <= 0 || maxBytes > 1<<40 || input.Bridge.Size <= 0 || input.Bridge.Size >= maxBytes {
		return fail()
	}
	until := s.requestUntil
	if s.until.Before(until) {
		until = s.until
	}
	ctx, cancel := context.WithDeadline(s.ctx, until)
	defer cancel()
	p, h := s.parent, s.parent.history
	verifier, err := c.NewPITRByteVerifier(h.review.Account, h.basis.protection.Home, h.basis.recovery.bucket, input.Bridge.Size)
	if err != nil {
		return fail()
	}
	pitr, err := verifier.VerifyPITRBytes(ctx, input)
	if err != nil || !s.current() {
		return fail()
	}
	route, err := c.VerifyClaimedOriginalVMMaintenanceRouteBytes(ctx, OriginalVMMaintenanceClaimedRouteOptions{
		Directory: h.basis.source.directory, ReviewJSON: p.approval.PlanJSON(), Account: h.review.Account,
		Project: h.review.Project, Input: input, ByteReceipt: pitr,
	}, maxBytes-input.Bridge.Size)
	if err != nil || !s.current() {
		return fail()
	}
	boundary, err := c.InspectOriginalVMMaintenanceProviderBoundary(ctx, OriginalVMMaintenanceProviderBoundaryOptions{
		Directory: h.basis.source.directory, Approval: p.approval, RunningForecastJSON: running, RetainedForecastJSON: retained,
	})
	if err != nil || !s.current() {
		return fail()
	}
	return maintenanceResumeEvidence{pitr, route, boundary}, nil
}

func validMaintenancePITRResumed(r, previous hostmongo.PBMPITRMaintenanceState, started, now time.Time) bool {
	before, after := previous.Storage, r.Storage
	atLeast := func(a, b hostmongo.Timestamp) bool {
		return a.Seconds > b.Seconds || a.Seconds == b.Seconds && a.Increment >= b.Increment
	}
	return r.Enabled && !previous.Enabled && iamValidUTC(started) && iamValidUTC(now) && !now.Before(started) &&
		after.ConfigID == before.ConfigID && after.ConfigurationSHA256 == before.ConfigurationSHA256 &&
		after.ManifestSHA256 == before.ManifestSHA256 && maintenanceNonzeroHash(after.DocumentSHA256) &&
		after.DocumentSHA256 != before.DocumentSHA256 && after.Epoch != before.Epoch &&
		atLeast(after.Epoch, before.ClusterTime) && atLeast(after.ClusterTime, after.Epoch) &&
		maintenanceTimeBetween(after.ObservedAt, started, now)
}

func (s *maintenanceResumeController) resumePITR(until time.Time) error {
	if s == nil {
		return errVMMaintenanceSession
	}
	s.mu.Lock()
	if !s.current() || s.recovery == nil || s.pitr != nil || !s.validRecovery(*s.recovery, s.last) {
		s.failed = true
		if s.wire != nil {
			_ = s.wire.Close()
		}
		s.mu.Unlock()
		return errVMMaintenanceSession
	}
	proof := *s.recovery
	raw, err := json.Marshal(proof)
	s.mu.Unlock()
	if err != nil {
		return errVMMaintenanceSession
	}
	_, err = s.exchange("resume-pitr", raw, until, func(_ context.Context, result hostoperation.MaintenanceCommandResult) error {
		var state hostmongo.PBMPITRMaintenanceState
		if s.pitr != nil || !s.validRecovery(proof, result.CompletedAt) || !s.validRecovery(proof, s.parent.clock().UTC()) ||
			!canonicalGrowthRecord(result.Receipt, &state) ||
			!validMaintenancePITRResumed(state, s.health.Paused.Paused, s.commandStarted, result.CompletedAt) ||
			!validMaintenancePITRResumed(state, s.health.Paused.Paused, s.commandStarted, s.parent.clock().UTC()) {
			return errVMMaintenanceSession
		}
		s.pitr = &state
		return nil
	})
	return err
}
