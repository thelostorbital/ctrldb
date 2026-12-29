// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// This command records local consent only. It cannot construct a provider,
// refresh observations or acquire mutation authority from a saved plan.
func (run *invocation) approveProvisioning(args []string) int {
	set := newFlagSet("provision approve", run.stderr)
	input := set.String("plan", "", "exact saved deployment plan")
	approved := set.String("approve-plan", "", "complete SHA-256 of the reviewed plan")
	account := set.String("account", "", "explicit approving account")
	project := set.String("project", "", "explicit project matching the plan")
	costPath := set.String("cost-review", "", "private forecast written by provision cost --review-out")
	approvedCost := set.String("approve-cost", "", "SHA-256 of the exact reviewed forecast bytes")
	guardPath := set.String("guard-policy", "", "private readback of the existing project deletion guard")
	guardHash := set.String("approve-guard", "", "SHA-256 of the exact reviewed guard readback")
	retain := set.Bool("retain-bootstrap-buckets", false, "accept retaining the planned audit/control buckets after failure; no automatic rollback deletion")
	trust := set.Bool("trust-guard-administrators", false, "accept that trusted administrators preserve the guard throughout the operation")
	output := set.String("approval-out", "", "create-only local consent artifact (0600)")
	asJSON := set.Bool("json", false, "emit local consent summary")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *input == "" || *approved == "" || *account == "" || *project == "" || *output == "" || (*costPath == "") != (*approvedCost == "") {
		return ExitUsage
	}
	storageRequested := *guardPath != "" || *guardHash != "" || *retain || *trust
	if storageRequested && (*guardPath == "" || *guardHash == "" || !*retain || !*trust || *costPath == "") {
		run.errorf("storage consent requires --guard-policy, --approve-guard, --retain-bootstrap-buckets, --trust-guard-administrators and cost consent")
		return ExitUsage
	}
	if run.environment.Context.Err() != nil {
		return ExitPreconditionFailed
	}
	raw, err := readLocalArtifact(*input, provision.MaxPlanBytes)
	if err != nil {
		run.errorf("read deployment plan: %v", err)
		return ExitPreconditionFailed
	}
	plan, err := provision.Parse(raw)
	if err != nil {
		run.errorf("deployment plan rejected: %v", err)
		return ExitPreconditionFailed
	}
	at, err := run.deploymentConsentTime(time.Time{})
	if err != nil {
		run.errorf("approval clock unavailable")
		return ExitPreconditionFailed
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		run.errorf("operation ID unavailable")
		return ExitError
	}
	var approval control.DeploymentApproval
	operation := "op-" + hex.EncodeToString(nonce[:])
	if *costPath != "" {
		cost, readErr := readLocalArtifact(*costPath, control.MaxDeploymentCostReviewBytes)
		if readErr != nil {
			run.errorf("read cost review: %v", readErr)
			return ExitPreconditionFailed
		}
		if storageRequested {
			guard, readErr := readLocalArtifact(*guardPath, 64<<10)
			if readErr != nil {
				run.errorf("read guard policy: %v", readErr)
				return ExitPreconditionFailed
			}
			approval, err = control.PrepareDeploymentStorageApproval(plan, operation, *account, *project, *approved, cost, *approvedCost, control.DeploymentStorageConsent{GuardPolicy: guard, GuardSHA256: *guardHash, RetainBootstrapBuckets: *retain, TrustGuardAdministrators: *trust}, at)
		} else {
			approval, err = control.PrepareDeploymentCostApproval(plan, operation, *account, *project, *approved, cost, *approvedCost, at)
		}
	} else {
		approval, err = control.PrepareDeploymentApproval(plan, operation, *account, *project, *approved, at)
	}
	if err != nil {
		run.errorf("deployment consent rejected: %v", err)
		return ExitApprovalRequired
	}
	before, err := run.deploymentConsentTime(at)
	review, reviewErr := plan.Review(before)
	if err != nil || reviewErr != nil || run.environment.Context.Err() != nil || !approval.ValidAt(before) || (review.EvidenceValidity != "current" && *costPath == "") || (*costPath != "" && !approval.ReviewedCostCurrentAt(before)) {
		run.errorf("deployment plan or observations expired before recording consent")
		return ExitStalePlan
	}
	if err := writeExclusive(*output, approval.JSON()); err != nil {
		run.errorf("write local deployment consent: %v", err)
		return ExitError
	}
	after, err := run.deploymentConsentTime(before)
	if err != nil || run.environment.Context.Err() != nil || !approval.ValidAt(after) || (*costPath != "" && !approval.ReviewedCostCurrentAt(after)) {
		run.errorf("consent output was written but completion could not be verified; preserve it for inspection")
		return ExitStalePlan
	}
	scope := approval.Scope()
	if *asJSON {
		return run.writeJSON(struct {
			Schema               string    `json:"schema"`
			CostReviewSHA256     string    `json:"costReviewSha256,omitempty"`
			PlanEvidenceValidity string    `json:"planEvidenceValidity"`
			OperationID          string    `json:"operationId"`
			PlanSHA256           string    `json:"planSha256"`
			ApprovalSHA256       string    `json:"approvalSha256"`
			PolicySHA256         string    `json:"proposedPolicySha256"`
			ValidUntil           time.Time `json:"validUntil"`
			Admission            string    `json:"executionAdmission"`
			LiveApplyEnabled     bool      `json:"liveApplyEnabled"`
		}{"DeploymentConsentSummaryV1", approval.CostReviewSHA256(), review.EvidenceValidity, scope.OperationID, scope.PlanSHA256, scope.EnvelopeSHA256, review.PolicySHA256, approval.ValidUntil(), "not-established", false})
	}
	run.outputf("Recorded local consent for operation %s; approval SHA-256 %s; expires %s", scope.OperationID, scope.EnvelopeSHA256, approval.ValidUntil().Format(time.RFC3339))
	if approval.CostReviewSHA256() != "" {
		run.outputf("Reviewed forecast SHA-256: %s; saved plan observations: %s. Estimate assumptions are bound to this consent; the final bill is not guaranteed.", approval.CostReviewSHA256(), review.EvidenceValidity)
	}
	run.outputf("Provider admission and stored policy approval are not established. Deployment execution remains unavailable.")
	return ExitOK
}

// Do not round approval clocks: truncation can hide a subsecond rollback or
// allow consent beyond a fractional provider evidence deadline.
func (run *invocation) deploymentConsentTime(notBefore time.Time) (time.Time, error) {
	now := run.environment.Now().UTC()
	if now.IsZero() || (!notBefore.IsZero() && now.Before(notBefore)) {
		return time.Time{}, errors.New("deployment consent clock unavailable or moved backward")
	}
	return now, nil
}
