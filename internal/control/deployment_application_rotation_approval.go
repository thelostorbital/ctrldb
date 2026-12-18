// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// ApplicationRotationCredentialLifetime bounds controller use of each temporary
// OS Login administrator certificate. Provider expiry may shorten this window.
const ApplicationRotationCredentialLifetime = 5 * time.Minute

// PrepareApplicationRotationPreparationApproval binds consent to preparation of
// one reviewed idle slot. Publication, consumer handover and retirement are
// outside this contract. Approval does not authenticate historical observations
// or establish live recovery, host exclusion or a durable mutation intent.
func PrepareApplicationRotationPreparationApproval(review []byte, operation, account, approvedHash, environment string, at time.Time) (DeploymentApproval, error) {
	return prepareApplicationRotationApproval(review, operation, account, approvedHash, environment, at, "ApplicationRotationReviewV1")
}

// PrepareApplicationRotationApproval binds the complete V2 lifecycle, including
// publication, manual restart, connection convergence, retirement and recovery.
// It does not supply native custody, execute work, or authorize a future reaper
// without an independently verified, durable delegation.
func PrepareApplicationRotationApproval(review []byte, operation, account, approvedHash, environment string, at time.Time) (DeploymentApproval, error) {
	return prepareApplicationRotationApproval(review, operation, account, approvedHash, environment, at, "ApplicationRotationReviewV2")
}

func prepareApplicationRotationApproval(review []byte, operation, account, approvedHash, environment string, at time.Time, schema string) (DeploymentApproval, error) {
	fail := func() (DeploymentApproval, error) {
		return DeploymentApproval{}, invalidBootstrapRecord("application rotation approval binding")
	}
	r, err := hostoperation.ParseApplicationRotationReview(review, at)
	if err != nil || r.Schema != schema {
		return fail()
	}
	digest, err := hashJSON(json.RawMessage(review))
	if err != nil || !validUTC(at) || operation != r.OperationID || !operationIDPattern.MatchString(operation) || !validPrincipal(account) || account != r.Account || approvedHash != digest || environment != r.Environment {
		return fail()
	}
	steps := []string{"verify-original-custody", "refresh-recovery-and-secret-state", "prepare-idle-application-slot", "verify-prepared-credential"}
	if schema == "ApplicationRotationReviewV2" {
		steps = append([]string{steps[0], "issue-temporary-os-admin-login-certificates"}, steps[1:]...)
		steps = append(steps, "publish-prepared-secret-version", "confirm-manual-consumer-restart", "verify-two-connection-samples-30-seconds-apart", "retire-old-slot-with-reviewed-policy", "disable-old-secret-version-without-destroying", "verify-application-health-and-new-pitr", "record-active-slot-and-update-documentation", "preserve-live-state-derived-rollback")
	}
	stepsHash, err := hashJSON(steps)
	if err != nil {
		return fail()
	}
	record := deploymentApprovalRecord{Schema: "DeploymentApprovalV1", WorkflowID: domain.ApplicationRotationWorkflowID, OperationID: operation, Account: account, Project: r.Observation.Resources.Project, Environment: r.Environment, PlanID: "plan-" + digest[:16], PlanDocumentSHA256: digest, PlanBytesSHA256: digest, StepsSHA256: stepsHash, Plan: bytes.Clone(review), ApprovedAt: at, ValidUntil: r.ValidUntil}
	record.ApprovalSHA256, err = hashJSON(record)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > MaxEnvelopeBytes {
		return fail()
	}
	return DeploymentApproval{record: record, document: raw, validatedSHA256: sha256.Sum256(raw), rotation: &r}, nil
}

// ReviewedApplicationRotationPreparation returns a detached, validated review.
// No other deployment capability accepts this preparation approval.
func (a DeploymentApproval) ReviewedApplicationRotationPreparation() (hostoperation.ApplicationRotationReview, error) {
	return a.reviewedApplicationRotation("ApplicationRotationReviewV1")
}

// ReviewedApplicationRotation returns detached full-lifecycle consent. A V1
// preparation approval is never sufficient for this accessor.
func (a DeploymentApproval) ReviewedApplicationRotation() (hostoperation.ApplicationRotationReview, error) {
	return a.reviewedApplicationRotation("ApplicationRotationReviewV2")
}

func (a DeploymentApproval) reviewedApplicationRotation(schema string) (hostoperation.ApplicationRotationReview, error) {
	fail := func() (hostoperation.ApplicationRotationReview, error) {
		return hostoperation.ApplicationRotationReview{}, invalidBootstrapRecord("reviewed application rotation changed")
	}
	if a.record.WorkflowID != domain.ApplicationRotationWorkflowID || a.rotation == nil || a.rotation.Schema != schema || !a.ValidAt(a.record.ApprovedAt) {
		return fail()
	}
	raw, err := json.Marshal(*a.rotation)
	if err != nil || !bytes.Equal(raw, a.record.Plan) {
		return fail()
	}
	return hostoperation.ParseApplicationRotationReview(raw, a.record.ApprovedAt)
}

// DuringApplicationRotationPreparationStage continuously observes ownership.
// The callback must independently verify original custody, live recovery and
// secret state, acquire host/admin exclusion, and persist intent before any
// credential change. This guard dispatches nothing and permits no publication,
// consumer handover or retirement.
func DuringApplicationRotationPreparationStage(ctx context.Context, owner *DeploymentOwnership, approval DeploymentApproval, until time.Time, work func(context.Context) error) (OwnershipEvidence, error) {
	return duringApplicationRotationStage(ctx, owner, approval, until, "ApplicationRotationReviewV1", work)
}

// DuringApplicationRotationStage requires full lifecycle consent and continuously
// observes its owner. Each mutation must independently enforce the approved
// policy, fresh native/resource custody, recovery and durable intent. This
// monitor does not execute a mutation or authorize work after approval expiry.
func DuringApplicationRotationStage(ctx context.Context, owner *DeploymentOwnership, approval DeploymentApproval, until time.Time, work func(context.Context) error) (OwnershipEvidence, error) {
	return duringApplicationRotationStage(ctx, owner, approval, until, "ApplicationRotationReviewV2", work)
}

func duringApplicationRotationStage(ctx context.Context, owner *DeploymentOwnership, approval DeploymentApproval, until time.Time, schema string, work func(context.Context) error) (OwnershipEvidence, error) {
	fail := func() (OwnershipEvidence, error) {
		return OwnershipEvidence{}, invalidBootstrapRecord("application rotation requires its current approval and continuous owner")
	}
	if ctx == nil || ctx.Err() != nil || owner == nil || owner.clock == nil || work == nil {
		return fail()
	}
	if _, err := approval.reviewedApplicationRotation(schema); err != nil {
		return fail()
	}
	owner.mu.Lock()
	matched := !owner.lost && owner.scope == approval.Scope()
	owner.mu.Unlock()
	now := owner.clock().UTC()
	if !matched || !approval.ValidAt(now) || !now.Before(until) || until.After(approval.ValidUntil()) {
		return fail()
	}
	evidence, err := owner.duringWork(ctx, until, func(callCtx context.Context) error {
		if !approval.ValidAt(owner.clock().UTC()) {
			return invalidBootstrapRecord("application rotation approval expired during stage")
		}
		return work(callCtx)
	})
	if err != nil {
		return OwnershipEvidence{}, err
	}
	if !approval.ValidAt(owner.clock().UTC()) {
		return fail()
	}
	return evidence, nil
}
