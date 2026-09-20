// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

// ValidateConfigurationPermissionEvidence checks the complete compiler-owned
// catalogue before exposing a read-only proof. It creates no approval.
func ValidateConfigurationPermissionEvidence(configuration config.HarnessConfiguration, account string, evidence PermissionEvidence, now time.Time) error {
	if !validUTC(now) || evidence.ValidUntil.Sub(evidence.ObservedAt) > observation.MaxEvidenceLifetime {
		return blocked("permission admission")
	}
	grants, err := ExpectedPermissionGrants(configuration, account)
	if err != nil || len(grants) == 0 {
		return blocked("permission catalogue")
	}
	requirements := make([]PermissionRequirement, len(grants))
	for index, grant := range grants {
		requirements[index] = grant.PermissionRequirement
	}
	return validatePermissionEvidence(evidence, []stepDefinition{{forwardPermissions: requirements}}, account, configuration.Project(), now)
}

// ValidateStepPermissionEvidence checks current permission evidence against the
// immutable intent catalogue. It does not extend plan approval, prove current
// credentials, or authorize dispatch. The evidence may be newer than the plan:
// only the exact principal, resources, permissions, and ordering are accepted.
func ValidateStepPermissionEvidence(plan CompiledPlan, stepID string, evidence PermissionEvidence, now time.Time) error {
	if plan.DocumentHash() == "" || !validUTC(now) || evidence.ValidUntil.Sub(evidence.ObservedAt) > observation.MaxEvidenceLifetime {
		return blocked("step permission admission")
	}
	for _, intent := range plan.Intents() {
		if intent.StepID != stepID {
			continue
		}
		if len(intent.ForwardPermissions) == 0 {
			return blocked("step permission catalogue")
		}
		return validatePermissionEvidence(evidence, []stepDefinition{{forwardPermissions: intent.ForwardPermissions}}, plan.Plan().Principal, plan.Plan().ProjectID, now)
	}
	return blocked("unknown permission step")
}

// ValidateClaimPermissionEvidence preserves legacy complete-plan readers while
// refusing claims that omit fresh positive evidence for staged plans.
func ValidateClaimPermissionEvidence(plan CompiledPlan, step string, evidence *PermissionEvidence, at time.Time) error {
	if plan.DocumentHash() == "" || !validUTC(at) || at.Before(plan.Plan().CreatedAt) || !at.Before(plan.Plan().ExpiresAt) {
		return blocked("claim permission plan or time")
	}
	if evidence != nil {
		return ValidateStepPermissionEvidence(plan, step, *evidence, at)
	}
	if plan.RequiresStepPermissionEvidence() {
		return blocked("staged claim requires fresh permission evidence")
	}
	for _, intent := range plan.Intents() {
		if intent.StepID == step {
			return nil
		}
	}
	return blocked("unknown claim step")
}

// ClaimEvidenceDeadline keeps operator approval independent from renewable
// observations. Only staged plans with complete, fresh step proof can outlive
// their original discovery window. Legacy plans keep their original limits.
func ClaimEvidenceDeadline(plan CompiledPlan, step string, proof *PermissionEvidence, observedAt, observationUntil, approvalUntil, claimedAt time.Time) (time.Time, error) {
	if err := ValidateClaimPermissionEvidence(plan, step, proof, claimedAt); err != nil {
		return time.Time{}, err
	}
	if !validUTC(observedAt) || !validUTC(observationUntil) || !validUTC(approvalUntil) ||
		claimedAt.Before(observedAt) || !observedAt.Before(observationUntil) {
		return time.Time{}, blocked("claim observation window")
	}
	deadline := plan.Plan().ExpiresAt
	for _, at := range []time.Time{observationUntil, approvalUntil} {
		if at.Before(deadline) {
			deadline = at
		}
	}
	if proof != nil && proof.ValidUntil.Before(deadline) {
		deadline = proof.ValidUntil
	}
	if plan.RequiresStepPermissionEvidence() {
		if observedAt.Before(plan.Plan().CreatedAt) ||
			observationUntil.Sub(observedAt) > observation.MaxEvidenceLifetime || proof.ObservedAt.Before(observedAt) {
			return time.Time{}, blocked("fresh claim observation")
		}
	} else {
		for _, at := range []time.Time{plan.Binding().ValidUntil, plan.PermissionEvidence().ValidUntil} {
			if at.Before(deadline) {
				deadline = at
			}
		}
	}
	if !claimedAt.Before(deadline) {
		return time.Time{}, blocked("claim authorization expired")
	}
	return deadline, nil
}
