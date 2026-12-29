// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// DeploymentApproval records explicit consent to one unchanged deployment
// review. It is not evidence of execution readiness, credentials, permissions,
// ownership or cleanup safety. All saved blockers remain in the embedded plan.
// A production admission gate must independently establish those prerequisites.
type DeploymentApproval struct {
	record   deploymentApprovalRecord
	document []byte
	// Issued only after full construction/import validation; never serialized.
	validatedSHA256 [sha256.Size]byte
	reviewedPlan    provision.Plan
	teardown        *provision.TeardownReview
	closure         *provision.FailedApplyCloseReview
	restore         *provision.RestoreReview
	growth          *provision.DiskGrowthReview
	maintenance     *provision.VMMaintenanceReview
	inspection      *provision.HostInspectionReview
	rotation        *hostoperation.ApplicationRotationReview
}
type deploymentApprovalRecord struct {
	Schema             string                    `json:"schema"`
	WorkflowID         string                    `json:"workflowId"`
	OperationID        string                    `json:"operationId"`
	Account            string                    `json:"account"`
	Project            string                    `json:"project"`
	Environment        string                    `json:"environment"`
	PlanID             string                    `json:"planId"`
	PlanDocumentSHA256 string                    `json:"planDocumentSha256"`
	PlanBytesSHA256    string                    `json:"planBytesSha256"`
	StepsSHA256        string                    `json:"stepsSha256"`
	Plan               json.RawMessage           `json:"plan"`
	CostReview         []byte                    `json:"costReview,omitempty"`
	CostReviewSHA256   string                    `json:"costReviewSha256,omitempty"`
	StorageConsent     *DeploymentStorageConsent `json:"storageConsent,omitempty"`
	ApprovedAt         time.Time                 `json:"approvedAt"`
	ValidUntil         time.Time                 `json:"validUntil"`
	ApprovalSHA256     string                    `json:"approvalSha256"`
}

// PrepareDeploymentApproval requires explicit actor, project, operation and
// reviewed hash. The original evidence must still be current when consent is
// recorded; later execution must refresh evidence without extending consent.
func PrepareDeploymentApproval(plan provision.Plan, operation, account, project, approvedHash string, at time.Time) (DeploymentApproval, error) {
	return prepareDeploymentApproval(plan, operation, account, project, approvedHash, nil, "", nil, at)
}

// PrepareDeploymentCostApproval also binds consent to exact reviewed forecast
// bytes. The fixed plan window and forecast must be current; older plan
// observations may have expired while pricing. They never become execution
// evidence. This does not import saved prices as current provider authority.
func PrepareDeploymentCostApproval(plan provision.Plan, operation, account, project, approvedHash string, costReview []byte, approvedCostHash string, at time.Time) (DeploymentApproval, error) {
	if len(costReview) == 0 || approvedCostHash == "" {
		return DeploymentApproval{}, invalidBootstrapRecord("cost review consent required")
	}
	return prepareDeploymentApproval(plan, operation, account, project, approvedHash, costReview, approvedCostHash, nil, at)
}

func prepareDeploymentApproval(plan provision.Plan, operation, account, project, approvedHash string, costReview []byte, approvedCostHash string, storage *DeploymentStorageConsent, at time.Time) (DeploymentApproval, error) {
	var header struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(plan.JSON(), &header) != nil || header.Schema != "ProvisioningPlanV2" {
		return DeploymentApproval{}, invalidBootstrapRecord("deployment approval requires current plan schema")
	}
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" || (review.EvidenceValidity != "current" && len(costReview) == 0) || !validUTC(at) || !operationIDPattern.MatchString(operation) || !validPrincipal(account) || account != review.Account || project != review.Project || approvedHash != review.DocumentSHA256 || !sha256Pattern.MatchString(approvedHash) {
		return DeploymentApproval{}, invalidBootstrapRecord("deployment approval binding")
	}
	if len(costReview) > 0 || approvedCostHash != "" {
		if err := validateDeploymentCostConsent(costReview, approvedCostHash, review, at); err != nil {
			return DeploymentApproval{}, err
		}
	}
	if storage != nil {
		if len(costReview) == 0 || !storage.valid() {
			return DeploymentApproval{}, invalidBootstrapRecord("storage consequence consent required")
		}
		detached := *storage
		detached.GuardPolicy = bytes.Clone(storage.GuardPolicy)
		storage = &detached
	}
	// Production lock lineage identifies the full saved plan and its exact step
	// contract. It does not reinterpret the test-harness compiled-plan schema.
	planHash, err := hashJSON(json.RawMessage(plan.JSON()))
	if err != nil {
		return DeploymentApproval{}, err
	}
	stepsHash, err := hashJSON(review.Steps)
	if err != nil {
		return DeploymentApproval{}, err
	}
	r := deploymentApprovalRecord{Schema: "DeploymentApprovalV1", WorkflowID: domain.ProvisioningWorkflowID, OperationID: operation, Account: account, Project: project, Environment: review.Environment, PlanID: "plan-" + approvedHash[:16], PlanDocumentSHA256: approvedHash, PlanBytesSHA256: planHash, StepsSHA256: stepsHash, Plan: plan.JSON(), CostReview: bytes.Clone(costReview), CostReviewSHA256: approvedCostHash, StorageConsent: storage, ApprovedAt: at, ValidUntil: review.ExpiresAt}
	r.ApprovalSHA256, err = hashJSON(r)
	if err != nil {
		return DeploymentApproval{}, err
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > MaxEnvelopeBytes {
		return DeploymentApproval{}, invalidBootstrapRecord("deployment approval size or encoding")
	}
	return DeploymentApproval{record: r, document: raw, validatedSHA256: sha256.Sum256(raw), reviewedPlan: plan}, nil
}

// PrepareTeardownApproval binds consent to one exact, current disposable
// teardown review. The operator supplies the full review digest and the
// environment name. It carries no cost or storage consent, and its plan
// accessors refuse, so it can never drive a provisioning stage.
func PrepareTeardownApproval(review []byte, operation, account, approvedHash, environment string, at time.Time) (DeploymentApproval, error) {
	fail := func() (DeploymentApproval, error) {
		return DeploymentApproval{}, invalidBootstrapRecord("teardown approval binding")
	}
	r, err := provision.ParseTeardownReview(review)
	if err != nil {
		return fail()
	}
	digest, err := r.SHA256()
	if err != nil || !validUTC(at) || !r.ValidAt(at) || operation != r.OperationID || !operationIDPattern.MatchString(operation) || !validPrincipal(account) || account != r.Account || approvedHash != digest || environment != r.Environment {
		return fail()
	}
	stepsHash, err := hashJSON(r.Resources)
	if err != nil {
		return fail()
	}
	record := deploymentApprovalRecord{Schema: "DeploymentApprovalV1", WorkflowID: domain.TeardownWorkflowID, OperationID: operation, Account: account, Project: r.Project, Environment: r.Environment, PlanID: "plan-" + digest[:16], PlanDocumentSHA256: digest, PlanBytesSHA256: digest, StepsSHA256: stepsHash, Plan: bytes.Clone(review), ApprovedAt: at, ValidUntil: r.ValidUntil}
	record.ApprovalSHA256, err = hashJSON(record)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > MaxEnvelopeBytes {
		return fail()
	}
	return DeploymentApproval{record: record, document: raw, validatedSHA256: sha256.Sum256(raw), teardown: &r}, nil
}

// PrepareFailedApplyCloseApproval binds consent to one exact, current review
// of a failed disposable apply's closure, like a teardown approval: the full
// review digest, environment and operation are typed back. It carries no cost
// or storage consent and authorizes no deletion.
func PrepareFailedApplyCloseApproval(review []byte, operation, account, approvedHash, environment string, at time.Time) (DeploymentApproval, error) {
	fail := func() (DeploymentApproval, error) {
		return DeploymentApproval{}, invalidBootstrapRecord("failed apply close approval binding")
	}
	r, err := provision.ParseFailedApplyCloseReview(review)
	if err != nil {
		return fail()
	}
	digest, err := r.SHA256()
	if err != nil || !validUTC(at) || !r.ValidAt(at) || operation != r.OperationID || !operationIDPattern.MatchString(operation) || !validPrincipal(account) || account != r.Account || approvedHash != digest || environment != r.Environment {
		return fail()
	}
	stepsHash, err := hashJSON(r.Resources)
	if err != nil {
		return fail()
	}
	record := deploymentApprovalRecord{Schema: "DeploymentApprovalV1", WorkflowID: domain.FailedApplyCloseWorkflowID, OperationID: operation, Account: account, Project: r.Project, Environment: r.Environment, PlanID: "plan-" + digest[:16], PlanDocumentSHA256: digest, PlanBytesSHA256: digest, StepsSHA256: stepsHash, Plan: bytes.Clone(review), ApprovedAt: at, ValidUntil: r.ValidUntil}
	record.ApprovalSHA256, err = hashJSON(record)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > MaxEnvelopeBytes {
		return fail()
	}
	return DeploymentApproval{record: record, document: raw, validatedSHA256: sha256.Sum256(raw), closure: &r}, nil
}

// ReviewedFailedApplyClose returns the immutable close review validated at
// approval.
func (a DeploymentApproval) ReviewedFailedApplyClose() (provision.FailedApplyCloseReview, error) {
	if a.record.WorkflowID != domain.FailedApplyCloseWorkflowID || a.closure == nil || !a.ValidAt(a.record.ApprovedAt) {
		return provision.FailedApplyCloseReview{}, invalidBootstrapRecord("reviewed failed apply close changed")
	}
	raw, err := json.Marshal(*a.closure)
	if err != nil || !bytes.Equal(raw, a.record.Plan) {
		return provision.FailedApplyCloseReview{}, invalidBootstrapRecord("reviewed failed apply close changed")
	}
	return *a.closure, nil
}

// PrepareRestoreApproval binds one operator approval to an exact restore
// review: its digest, the budget ceiling it states and its validity.
func PrepareRestoreApproval(review []byte, operation, account, approvedHash, environment string, at time.Time) (DeploymentApproval, error) {
	fail := func() (DeploymentApproval, error) {
		return DeploymentApproval{}, invalidBootstrapRecord("restore approval binding")
	}
	r, err := provision.ParseRestoreReview(review)
	if err != nil {
		return fail()
	}
	digest, err := r.SHA256()
	if err != nil || !validUTC(at) || !r.ValidAt(at) || operation != r.OperationID || !operationIDPattern.MatchString(operation) || !validPrincipal(account) || account != r.Account || approvedHash != digest || environment != r.Environment {
		return fail()
	}
	stepsHash, err := hashJSON(provision.RestoreTargetResources)
	if err != nil {
		return fail()
	}
	record := deploymentApprovalRecord{Schema: "DeploymentApprovalV1", WorkflowID: domain.RestoreWorkflowID, OperationID: operation, Account: account, Project: r.Project, Environment: r.Environment, PlanID: "plan-" + digest[:16], PlanDocumentSHA256: digest, PlanBytesSHA256: digest, StepsSHA256: stepsHash, Plan: bytes.Clone(review), ApprovedAt: at, ValidUntil: r.ValidUntil}
	record.ApprovalSHA256, err = hashJSON(record)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > MaxEnvelopeBytes {
		return fail()
	}
	return DeploymentApproval{record: record, document: raw, validatedSHA256: sha256.Sum256(raw), restore: &r}, nil
}

func ParseDeploymentApproval(raw []byte) (DeploymentApproval, error) {
	fail := func() (DeploymentApproval, error) {
		return DeploymentApproval{}, invalidBootstrapRecord("deployment approval document")
	}
	if len(raw) == 0 || len(raw) > MaxEnvelopeBytes || !json.Valid(raw) {
		return fail()
	}
	var r deploymentApprovalRecord
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&r) != nil {
		return fail()
	}
	if r.WorkflowID == domain.ApplicationRotationWorkflowID {
		if len(r.CostReview) != 0 || r.CostReviewSHA256 != "" || r.StorageConsent != nil {
			return fail()
		}
		review, err := hostoperation.ParseApplicationRotationReview(r.Plan, r.ApprovedAt)
		if err != nil {
			return fail()
		}
		expected, err := prepareApplicationRotationApproval(r.Plan, r.OperationID, r.Account, r.PlanDocumentSHA256, r.Environment, r.ApprovedAt, review.Schema)
		if err != nil || !bytes.Equal(expected.document, raw) {
			return fail()
		}
		return expected, nil
	}
	if r.WorkflowID == domain.HostInspectionWorkflowID {
		if len(r.CostReview) != 0 || r.CostReviewSHA256 != "" || r.StorageConsent != nil {
			return fail()
		}
		expected, err := PrepareHostInspectionApproval(r.Plan, r.OperationID, r.Account, r.PlanDocumentSHA256, r.Environment, r.ApprovedAt)
		if err != nil || !bytes.Equal(expected.document, raw) {
			return fail()
		}
		return expected, nil
	}
	if r.WorkflowID == domain.VMMaintenanceWorkflowID {
		if len(r.CostReview) != 0 || r.CostReviewSHA256 != "" || r.StorageConsent != nil {
			return fail()
		}
		expected, err := PrepareVMMaintenanceApproval(r.Plan, r.OperationID, r.Account, r.PlanDocumentSHA256, r.Environment, r.ApprovedAt)
		if err != nil || !bytes.Equal(expected.document, raw) {
			return fail()
		}
		return expected, nil
	}
	if r.WorkflowID == domain.DiskGrowthWorkflowID {
		if len(r.CostReview) != 0 || r.CostReviewSHA256 != "" || r.StorageConsent != nil {
			return fail()
		}
		expected, err := PrepareDiskGrowthApproval(r.Plan, r.OperationID, r.Account, r.PlanDocumentSHA256, r.Environment, r.ApprovedAt)
		if err != nil || !bytes.Equal(expected.document, raw) {
			return fail()
		}
		return expected, nil
	}
	if r.WorkflowID == domain.RestoreWorkflowID {
		if len(r.CostReview) != 0 || r.CostReviewSHA256 != "" || r.StorageConsent != nil {
			return fail()
		}
		expected, err := PrepareRestoreApproval(r.Plan, r.OperationID, r.Account, r.PlanDocumentSHA256, r.Environment, r.ApprovedAt)
		if err != nil {
			return fail()
		}
		return importPostReleaseApproval(expected, r.PlanID, raw, "restore-")
	}
	if r.WorkflowID == domain.FailedApplyCloseWorkflowID {
		if len(r.CostReview) != 0 || r.CostReviewSHA256 != "" || r.StorageConsent != nil {
			return fail()
		}
		expected, err := PrepareFailedApplyCloseApproval(r.Plan, r.OperationID, r.Account, r.PlanDocumentSHA256, r.Environment, r.ApprovedAt)
		if err != nil || !bytes.Equal(expected.document, raw) {
			return fail()
		}
		return expected, nil
	}
	if r.WorkflowID == domain.TeardownWorkflowID {
		if len(r.CostReview) != 0 || r.CostReviewSHA256 != "" || r.StorageConsent != nil {
			return fail()
		}
		expected, err := PrepareTeardownApproval(r.Plan, r.OperationID, r.Account, r.PlanDocumentSHA256, r.Environment, r.ApprovedAt)
		if err != nil {
			return fail()
		}
		return importPostReleaseApproval(expected, r.PlanID, raw, "teardown-")
	}
	plan, err := provision.Parse(r.Plan)
	if err != nil {
		return fail()
	}
	// Exact reconstruction also rejects duplicate fields and trailing data.
	// The embedded plan uses its own strict schema, including permitted nulls.
	expected, err := prepareDeploymentApproval(plan, r.OperationID, r.Account, r.Project, r.PlanDocumentSHA256, r.CostReview, r.CostReviewSHA256, r.StorageConsent, r.ApprovedAt)
	if err != nil || !bytes.Equal(expected.document, raw) {
		return fail()
	}
	return expected, nil
}
func (a DeploymentApproval) CostReviewJSON() []byte   { return bytes.Clone(a.record.CostReview) }
func (a DeploymentApproval) CostReviewSHA256() string { return a.record.CostReviewSHA256 }

func (a DeploymentApproval) JSON() []byte     { return bytes.Clone(a.document) }
func (a DeploymentApproval) PlanJSON() []byte { return bytes.Clone(a.record.Plan) }
func (a DeploymentApproval) Scope() DeploymentOwnershipScope {
	r := a.record
	return DeploymentOwnershipScope{Account: r.Account, Project: r.Project, Environment: r.Environment, OperationID: r.OperationID, PlanSHA256: r.PlanDocumentSHA256, EnvelopeSHA256: r.ApprovalSHA256}
}
func (a DeploymentApproval) ValidUntil() time.Time { return a.record.ValidUntil }

// ValidAt validates exact consent and its fixed lifetime without asserting readiness.
// Construction/import already fully validates the embedded plan and manifest.
// Repeating that parse during every permission/lock check adds no evidence: the
// private seal proves these are the same validated bytes. The record must also
// encode to those exact bytes, so a mutated scope, plan or deadline is rejected.
// This seal is neither a serialized credential nor provider readiness evidence.
func (a DeploymentApproval) ValidAt(at time.Time) bool {
	if a.validatedSHA256 == ([sha256.Size]byte{}) || len(a.document) == 0 || len(a.document) > MaxEnvelopeBytes || sha256.Sum256(a.document) != a.validatedSHA256 || !validUTC(at) || at.Before(a.record.ApprovedAt) || !at.Before(a.record.ValidUntil) {
		return false
	}
	current, err := json.Marshal(a.record)
	return err == nil && bytes.Equal(current, a.document)
}

// ReviewedPlan returns the immutable plan validated at construction/import.
// Reusing it avoids reparsing the manifest during each ownership heartbeat.
// Exact consent and plan bytes are checked on every call. This does not assert
// current approval, credentials, permissions, resource state or execution readiness.
func (a DeploymentApproval) ReviewedPlan() (provision.Plan, error) {
	if a.record.WorkflowID != domain.ProvisioningWorkflowID || !a.ValidAt(a.record.ApprovedAt) || !bytes.Equal(a.reviewedPlan.JSON(), a.record.Plan) {
		return provision.Plan{}, invalidBootstrapRecord("reviewed deployment plan changed")
	}
	return a.reviewedPlan, nil
}

// WorkflowID names the approved operation kind; it is part of the sealed bytes.
func (a DeploymentApproval) WorkflowID() string { return a.record.WorkflowID }

// ReviewedRestore returns the immutable restore review validated at approval.
func (a DeploymentApproval) ReviewedRestore() (provision.RestoreReview, error) {
	if a.record.WorkflowID != domain.RestoreWorkflowID || a.restore == nil || !a.ValidAt(a.record.ApprovedAt) {
		return provision.RestoreReview{}, invalidBootstrapRecord("reviewed restore changed")
	}
	raw, err := json.Marshal(*a.restore)
	if err != nil || !bytes.Equal(raw, a.record.Plan) {
		return provision.RestoreReview{}, invalidBootstrapRecord("reviewed restore changed")
	}
	return *a.restore, nil
}

// ReviewedTeardown returns the immutable teardown review validated at
// construction/import. Provisioning approvals refuse.
func (a DeploymentApproval) ReviewedTeardown() (provision.TeardownReview, error) {
	if a.record.WorkflowID != domain.TeardownWorkflowID || a.teardown == nil || !a.ValidAt(a.record.ApprovedAt) {
		return provision.TeardownReview{}, invalidBootstrapRecord("reviewed teardown changed")
	}
	raw, err := json.Marshal(*a.teardown)
	if err != nil || !bytes.Equal(raw, a.record.Plan) {
		return provision.TeardownReview{}, invalidBootstrapRecord("reviewed teardown changed")
	}
	return *a.teardown, nil
}
