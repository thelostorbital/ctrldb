// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ApplicationRotationCustody retains the original native host and the shared
// automation gate while checking the signed request's live cloud ownership.
// It is not password-changing authority: fresh recovery and secret evidence,
// administrative exclusion and a durable intent are additional prerequisites.
// Callers must Close even after cancellation or refusal. A failed handle can
// never be revived, reconstructed from a report, or transferred to a new owner.
type ApplicationRotationCustody struct {
	mu                 sync.Mutex
	ctx                context.Context
	cancel             context.CancelFunc
	root               *os.Root
	pin                string
	request            ParsedApplicationRotationRequest
	owner              maintenanceLockObservation
	gate               *automationGate
	native             *bootHostCustody
	enrollment         map[string]enrollmentFileRecord
	activation         activationHistory
	history            applicationAccessHistory
	recovery           *ApplicationRotationRecoveryObservation
	recoveryStorage    host.PBMStorageConfiguration
	evidence           *applicationRotationEvidence
	retirementEvidence *applicationRotationRetirementEvidence
	graceDelegation    *applicationGraceDelegation
	graceReadiness     *hostsystemd.ApplicationGraceReadiness
	graceDirectories   *graceWorkerDirectories
	restart            *applicationRotationRestart
	handover           *rotationHandoverCustody
	preparation        *rotationPreparationState
	retirement         *rotationRetirementState
	graceScheduling    *applicationGraceSchedulingState
	metadata, api      *http.Client
	failed, closed     bool
}

// RetainEnrolledApplicationRotation verifies an envelope against the original
// enrolled controller key before acquiring any host capability. It performs no
// database or provider mutation and writes no journal. The root must remain open
// until Close; the caller's context bounds the entire retained session.
func RetainEnrolledApplicationRotation(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string, envelope []byte) (*ApplicationRotationCustody, error) {
	return retainEnrolledApplicationRotation(ctx, ctx, root, releaseKey, version, pin, envelope)
}

// Admission has its own command deadline; parent retains the session across
// later commands. A canceled admission still cancels every in-flight read.
func retainEnrolledApplicationRotation(ctx, parent context.Context, root *os.Root, releaseKey []byte, version, pin string, envelope []byte) (*ApplicationRotationCustody, error) {
	if ctx == nil || ctx.Err() != nil || parent == nil || parent.Err() != nil || root == nil {
		return nil, ErrApplicationRotationRequest
	}
	request, err := VerifyApplicationRotationEnvelope(root, pin, envelope, walltime.Now())
	if err != nil {
		return nil, ErrApplicationRotationRequest
	}
	gate, err := acquireAutomationGate(ctx)
	if err != nil {
		return nil, ErrApplicationRotationRequest
	}
	sessionCtx, cancel := context.WithCancel(parent)
	s := &ApplicationRotationCustody{ctx: sessionCtx, cancel: cancel, root: root, pin: pin, request: request, gate: gate, metadata: metadataClient(), api: escrowAPIClient()}
	good := false
	defer func() {
		if !good {
			_ = s.Close()
		}
	}()
	bounded, stop := context.WithDeadline(ctx, request.request.ValidUntil)
	stopSession := context.AfterFunc(sessionCtx, stop)
	defer stopSession()
	defer stop()
	owner, err := observeEnrolledApplicationRotation(bounded, root, request, pin, s.metadata, s.api)
	if err != nil {
		return nil, ErrApplicationRotationRequest
	}
	s.owner = owner
	proof, enrollment, activation, err := loadActivatedBoot(root, pin, walltime.Now())
	if err != nil || root.Name() != proof.Configuration().StackDirectory || currentBootAuthorized(root, activation, proof) != nil || !noMaintenanceFence(root, proof.SHA256()) {
		return nil, ErrApplicationRotationRequest
	}
	history, err := loadApplicationAccessHistory(root, proof, enrollment, request.request.Review.Observation.OriginalReceiptSHA256, walltime.Now())
	if err != nil || !request.matchesHistory(proof, enrollment, history) {
		return nil, ErrApplicationRotationRequest
	}
	s.enrollment, s.activation, s.history = enrollment, activation, history
	s.native, err = proof.retainHost(bounded, root, releaseKey, version)
	if err != nil || s.Revalidate(bounded) != nil {
		return nil, ErrApplicationRotationRequest
	}
	good = true
	return s, nil
}

// Revalidate brackets a new provider ownership read with the same retained
// native descriptors, enrollment, activation and original application receipt.
// A fresh matching read cannot repair a lost gate or an expired prior proof.
func (s *ApplicationRotationCustody) Revalidate(ctx context.Context) error {
	if s == nil {
		return ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.revalidate(ctx, s.request); err != nil {
		s.failed = true
		s.clearRecoveryEvidence()
		return ErrApplicationRotationRequest
	}
	return nil
}

// Caller holds mu. Only Refresh may present a different, authenticated request.
func (s *ApplicationRotationCustody) revalidate(ctx context.Context, request ParsedApplicationRotationRequest) error {
	if ctx == nil || ctx.Err() != nil || s.ctx == nil || s.ctx.Err() != nil || !request.fresh(walltime.Now()) || s.checkLocal(ctx) != nil {
		return ErrApplicationRotationRequest
	}
	bounded, cancel := context.WithDeadline(ctx, request.request.ValidUntil)
	defer cancel()
	// Closing or canceling the retained session also cancels this provider read,
	// even if the caller passed an unrelated context to Revalidate or Refresh.
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	if s.native.revalidate(bounded) != nil || !s.owner.fresh(s.native.proof.Configuration().Control, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	next, err := observeEnrolledApplicationRotation(bounded, s.root, request, s.pin, s.metadata, s.api)
	if err != nil || !rotationOwnerContinues(s.owner, next, request, walltime.Now()) || s.native.revalidate(bounded) != nil || s.checkLocal(bounded) != nil || !rotationOwnerContinues(s.owner, next, request, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	s.owner = next
	return nil
}

func (s *ApplicationRotationCustody) checkLocal(ctx context.Context) error {
	if s == nil || s.failed || s.closed || ctx == nil || ctx.Err() != nil || s.ctx == nil || s.ctx.Err() != nil || s.root == nil || s.native == nil || s.native.proof == nil || s.metadata == nil || s.api == nil ||
		s.retirement.check(s.root) != nil || s.graceScheduling.check(s.root) != nil || s.checkGraceReadiness(ctx) != nil || s.gate.check(ctx) != nil || !graceDispatchesQuiescent(s.root) || !s.request.fresh(walltime.Now()) || revalidateBootEnrollment(s.root, s.enrollment) != nil || s.activation.revalidate(s.root) != nil ||
		s.history.revalidate(s.root) != nil || !s.request.matchesHistory(s.native.proof, s.enrollment, s.history) || currentBootAuthorized(s.root, s.activation, s.native.proof) != nil || !noMaintenanceFence(s.root, s.native.proof.SHA256()) || s.preparation != nil && s.preparation.check(s.root) != nil || s.handover != nil && s.handover.check(s.root, s.request, walltime.Now()) != nil {
		return ErrApplicationRotationRequest
	}
	return nil
}

func rotationOwnerContinues(previous, next maintenanceLockObservation, request ParsedApplicationRotationRequest, now time.Time) bool {
	return now.Location() == time.UTC && request.fresh(now) && previous.fresh(previous.target, now) && next.fresh(previous.target, now) &&
		previous.review == request.binding && next.review == request.binding && !next.observedAt.Before(previous.observedAt) &&
		next.held.Continues(previous.held, now) && (next.held.SHA256() == previous.held.SHA256()) == (next.generation == previous.generation)
}

// Caller holds mu; renewal, closure and refusal invalidate every prior challenge.
func (s *ApplicationRotationCustody) clearRecoveryEvidence() {
	s.recovery = nil
	s.recoveryStorage = host.PBMStorageConfiguration{}
	s.evidence = nil
	s.retirementEvidence = nil
	s.clearGraceAdmission()
	s.restart = nil
	s.handover = nil
	if s.preparation != nil && (s.failed || s.closed) {
		s.preparation.credential = host.Secret{}
	}
}

// Close cancels in-flight reads before waiting for them, then releases only the
// local capabilities. It does not release the controller's cloud ownership.
func (s *ApplicationRotationCustody) Close() error {
	if s == nil {
		return nil
	}
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed, s.failed = true, true
	s.clearRecoveryEvidence()
	s.native.close()
	var err error
	if s.gate != nil {
		err = s.gate.close()
	}
	if s.metadata != nil {
		s.metadata.CloseIdleConnections()
	}
	if s.api != nil {
		s.api.CloseIdleConnections()
	}
	if err != nil {
		return ErrApplicationRotationRequest
	}
	return nil
}
