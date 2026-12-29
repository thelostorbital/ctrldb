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

// PrepareDiskGrowthApproval binds explicit consent to one complete growth
// proposal, including its irreversible change and recurring charge. It does
// not import proposal records as custody, pricing, recovery or lock evidence.
func PrepareDiskGrowthApproval(review []byte, operation, account, approvedHash, environment string, at time.Time) (DeploymentApproval, error) {
	fail := func() (DeploymentApproval, error) {
		return DeploymentApproval{}, invalidBootstrapRecord("disk growth approval binding")
	}
	r, err := provision.ParseDiskGrowthReview(review)
	if err != nil {
		return fail()
	}
	digest, err := r.SHA256()
	if err != nil || !validUTC(at) || !r.ValidAt(at) || operation != r.OperationID || !operationIDPattern.MatchString(operation) || !validPrincipal(account) || account != r.Account || approvedHash != digest || environment != r.Environment {
		return fail()
	}
	stepsHash, err := hashJSON([]string{"verify-recovery-and-ownership", "resize-original-data-disk", "grow-original-xfs-volume", "verify-cloud-and-filesystem", "record-completion-and-release"})
	if err != nil {
		return fail()
	}
	record := deploymentApprovalRecord{Schema: "DeploymentApprovalV1", WorkflowID: domain.DiskGrowthWorkflowID, OperationID: operation, Account: account, Project: r.Project, Environment: r.Environment, PlanID: "plan-" + digest[:16], PlanDocumentSHA256: digest, PlanBytesSHA256: digest, StepsSHA256: stepsHash, Plan: bytes.Clone(review), ApprovedAt: at, ValidUntil: r.ValidUntil}
	record.ApprovalSHA256, err = hashJSON(record)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > MaxEnvelopeBytes {
		return fail()
	}
	return DeploymentApproval{record: record, document: raw, validatedSHA256: sha256.Sum256(raw), growth: &r}, nil
}

// ReviewedDiskGrowth returns a detached historical proposal. It cannot be
// used to access provisioning, teardown or restore capabilities.
func (a DeploymentApproval) ReviewedDiskGrowth() (provision.DiskGrowthReview, error) {
	fail := func() (provision.DiskGrowthReview, error) {
		return provision.DiskGrowthReview{}, invalidBootstrapRecord("reviewed disk growth changed")
	}
	if a.record.WorkflowID != domain.DiskGrowthWorkflowID || a.growth == nil || !a.ValidAt(a.record.ApprovedAt) {
		return fail()
	}
	raw, err := json.Marshal(*a.growth)
	if err != nil || !bytes.Equal(raw, a.record.Plan) {
		return fail()
	}
	result := *a.growth
	result.ApplyPlan = bytes.Clone(result.ApplyPlan)
	return result, nil
}

// DuringDiskGrowthStage continuously observes the approved operation's owner.
// The concrete callback must also establish original resource custody, current
// permissions, recovery, cost and durable intent immediately before mutation.
func DuringDiskGrowthStage(ctx context.Context, owner *DeploymentOwnership, approval DeploymentApproval, until time.Time, work func(context.Context) error) (OwnershipEvidence, error) {
	fail := func() (OwnershipEvidence, error) {
		return OwnershipEvidence{}, invalidBootstrapRecord("disk growth requires its current approval and continuous owner")
	}
	if ctx == nil || ctx.Err() != nil || owner == nil || owner.clock == nil || work == nil {
		return fail()
	}
	if _, err := approval.ReviewedDiskGrowth(); err != nil {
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
			return invalidBootstrapRecord("disk growth approval expired during stage")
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
