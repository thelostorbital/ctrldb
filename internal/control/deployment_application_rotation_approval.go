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

// PrepareApplicationRotationPreparationApproval binds consent to preparation of
// one reviewed idle slot. Publication, consumer handover and retirement are
// outside this contract. Approval does not authenticate historical observations
// or establish live recovery, host exclusion or a durable mutation intent.
func PrepareApplicationRotationPreparationApproval(review []byte, operation, account, approvedHash, environment string, at time.Time) (DeploymentApproval, error) {
	fail := func() (DeploymentApproval, error) {
		return DeploymentApproval{}, invalidBootstrapRecord("application rotation preparation approval binding")
	}
	r, err := hostoperation.ParseApplicationRotationReview(review, at)
	if err != nil {
		return fail()
	}
	digest, err := hashJSON(json.RawMessage(review))
	if err != nil || !validUTC(at) || operation != r.OperationID || !operationIDPattern.MatchString(operation) || !validPrincipal(account) || account != r.Account || approvedHash != digest || environment != r.Environment {
		return fail()
	}
	stepsHash, err := hashJSON([]string{"verify-original-custody", "refresh-recovery-and-secret-state", "prepare-idle-application-slot", "verify-prepared-credential"})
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
	fail := func() (hostoperation.ApplicationRotationReview, error) {
		return hostoperation.ApplicationRotationReview{}, invalidBootstrapRecord("reviewed application rotation preparation changed")
	}
	if a.record.WorkflowID != domain.ApplicationRotationWorkflowID || a.rotation == nil || !a.ValidAt(a.record.ApprovedAt) {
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
	fail := func() (OwnershipEvidence, error) {
		return OwnershipEvidence{}, invalidBootstrapRecord("application rotation preparation requires its current approval and continuous owner")
	}
	if ctx == nil || ctx.Err() != nil || owner == nil || owner.clock == nil || work == nil {
		return fail()
	}
	if _, err := approval.ReviewedApplicationRotationPreparation(); err != nil {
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
			return invalidBootstrapRecord("application rotation preparation approval expired during stage")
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
