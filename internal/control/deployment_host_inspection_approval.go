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
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// PrepareHostInspectionApproval binds explicit consent to temporary OS Login
// credential issuance and original-host inspection only. It grants no stop,
// start, restart, service mutation, provisioning or restore capability.
func PrepareHostInspectionApproval(review []byte, operation, account, approvedHash, environment string, at time.Time) (DeploymentApproval, error) {
	fail := func() (DeploymentApproval, error) {
		return DeploymentApproval{}, invalidBootstrapRecord("host inspection approval binding")
	}
	r, err := provision.ParseHostInspectionReview(review)
	if err != nil {
		return fail()
	}
	digest, err := r.SHA256()
	if err != nil || !validUTC(at) || !r.ValidAt(at) || operation != r.OperationID || !operationIDPattern.MatchString(operation) || !validPrincipal(account) || account != r.Account || approvedHash != digest || environment != r.Environment {
		return fail()
	}
	stepsHash, err := hashJSON(r.Steps())
	if err != nil {
		return fail()
	}
	record := deploymentApprovalRecord{Schema: "DeploymentApprovalV1", WorkflowID: domain.HostInspectionWorkflowID, OperationID: operation, Account: account, Project: r.Project, Environment: r.Environment, PlanID: "plan-" + digest[:16], PlanDocumentSHA256: digest, PlanBytesSHA256: digest, StepsSHA256: stepsHash, Plan: bytes.Clone(review), ApprovedAt: at, ValidUntil: r.ValidUntil}
	record.ApprovalSHA256, err = hashJSON(record)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > MaxEnvelopeBytes {
		return fail()
	}
	return DeploymentApproval{record: record, document: raw, validatedSHA256: sha256.Sum256(raw), inspection: &r}, nil
}

// ReviewedHostInspection returns a detached historical proposal. It cannot be
// used to access provisioning, teardown, restore, disk-growth or VM maintenance
// capabilities.
func (a DeploymentApproval) ReviewedHostInspection() (provision.HostInspectionReview, error) {
	fail := func() (provision.HostInspectionReview, error) {
		return provision.HostInspectionReview{}, invalidBootstrapRecord("reviewed host inspection changed")
	}
	if a.record.WorkflowID != domain.HostInspectionWorkflowID || a.inspection == nil || !a.ValidAt(a.record.ApprovedAt) {
		return fail()
	}
	raw, err := json.Marshal(*a.inspection)
	if err != nil || !bytes.Equal(raw, a.record.Plan) {
		return fail()
	}
	result := *a.inspection
	result.ApplyPlan = bytes.Clone(result.ApplyPlan)
	return result, nil
}

// DuringHostInspectionStage continuously observes the inspection operation's
// owner. Before issuing a certificate the callback must independently validate
// original history, current VM/service account, login permissions and host key,
// and durably record the one-shot request. This guard itself dispatches nothing.
func DuringHostInspectionStage(ctx context.Context, owner *DeploymentOwnership, approval DeploymentApproval, until time.Time, work func(context.Context) error) (OwnershipEvidence, error) {
	fail := func() (OwnershipEvidence, error) {
		return OwnershipEvidence{}, invalidBootstrapRecord("host inspection requires its current approval and continuous owner")
	}
	if ctx == nil || ctx.Err() != nil || owner == nil || owner.clock == nil || work == nil {
		return fail()
	}
	if _, err := approval.ReviewedHostInspection(); err != nil {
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
			return invalidBootstrapRecord("host inspection approval expired during stage")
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
