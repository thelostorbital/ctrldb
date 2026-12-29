// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// PrepareVMMaintenanceApproval binds explicit consent to one complete VM lifecycle
// proposal, including downtime, PITR interruption and retained charges. It does
// not import proposal records as custody, pricing, recovery or lock evidence.
func PrepareVMMaintenanceApproval(review []byte, operation, account, approvedHash, environment string, at time.Time) (DeploymentApproval, error) {
	fail := func() (DeploymentApproval, error) {
		return DeploymentApproval{}, invalidBootstrapRecord("VM maintenance approval binding")
	}
	r, err := provision.ParseVMMaintenanceReview(review)
	if err != nil {
		return fail()
	}
	digest, err := r.SHA256()
	if err != nil || !validUTC(at) || !r.ValidAt(at) || operation != r.OperationID || !operationIDPattern.MatchString(operation) || !validPrincipal(account) || account != r.Account || approvedHash != digest || environment != r.Environment ||
		r.ServiceEvidenceSHA256 == strings.Repeat("0", 64) || r.ResourceObservationSHA256 == strings.Repeat("0", 64) {
		return fail()
	}
	stepsHash, err := hashJSON(r.Steps())
	if err != nil {
		return fail()
	}
	record := deploymentApprovalRecord{Schema: "DeploymentApprovalV1", WorkflowID: domain.VMMaintenanceWorkflowID, OperationID: operation, Account: account, Project: r.Project, Environment: r.Environment, PlanID: "plan-" + digest[:16], PlanDocumentSHA256: digest, PlanBytesSHA256: digest, StepsSHA256: stepsHash, Plan: bytes.Clone(review), ApprovedAt: at, ValidUntil: r.ValidUntil}
	record.ApprovalSHA256, err = hashJSON(record)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > MaxEnvelopeBytes {
		return fail()
	}
	return DeploymentApproval{record: record, document: raw, validatedSHA256: sha256.Sum256(raw), maintenance: &r}, nil
}

// ReviewedVMMaintenance returns a detached historical proposal. It cannot be
// used to access provisioning, teardown, restore or disk-growth capabilities.
func (a DeploymentApproval) ReviewedVMMaintenance() (provision.VMMaintenanceReview, error) {
	fail := func() (provision.VMMaintenanceReview, error) {
		return provision.VMMaintenanceReview{}, invalidBootstrapRecord("reviewed VM maintenance changed")
	}
	if a.record.WorkflowID != domain.VMMaintenanceWorkflowID || a.maintenance == nil || !a.ValidAt(a.record.ApprovedAt) {
		return fail()
	}
	raw, err := json.Marshal(*a.maintenance)
	if err != nil || !bytes.Equal(raw, a.record.Plan) {
		return fail()
	}
	result := *a.maintenance
	result.ApplyPlan = bytes.Clone(result.ApplyPlan)
	return result, nil
}

// DuringVMMaintenanceStage continuously observes the approved operation's owner.
// The concrete callback must also establish original resource custody, current
// permissions, recovery, host exclusion, cost and durable intent before mutation.
// It must enforce the reviewed action and step order; this ownership guard alone
// never selects or authorizes a particular provider request.
func DuringVMMaintenanceStage(ctx context.Context, owner *DeploymentOwnership, approval DeploymentApproval, until time.Time, work func(context.Context) error) (OwnershipEvidence, error) {
	fail := func() (OwnershipEvidence, error) {
		return OwnershipEvidence{}, invalidBootstrapRecord("VM maintenance requires its current approval and continuous owner")
	}
	if ctx == nil || ctx.Err() != nil || owner == nil || owner.clock == nil || work == nil {
		return fail()
	}
	if _, err := approval.ReviewedVMMaintenance(); err != nil {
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
			return invalidBootstrapRecord("VM maintenance approval expired during stage")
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
