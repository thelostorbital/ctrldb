// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// CheckDeploymentPolicyRecords compares stored record contents to the exact
// proposed policy. It does not prove provider provenance, freshness, AP-2
// approval history, complete cost coverage or permission to mutate anything.
// The provider reader must establish the original bucket and current generations.
func CheckDeploymentPolicyRecords(a DeploymentApproval, policyBytes, ceilingBytes []byte, at time.Time) error {
	if !a.ValidAt(at) || len(policyBytes) > maxSeedObjectBytes || len(ceilingBytes) > maxSeedObjectBytes {
		return ErrSeedIncompatible
	}
	var policy ApprovedPolicyV1
	var ceiling CostCeilingV1
	if decodeStrictSeed(policyBytes, &policy) != nil || policy.Schema != ApprovedPolicySchemaV1 || !sha256Pattern.MatchString(policy.SHA256) || !validPrincipal(policy.ApprovedBy) || !planIDPattern.MatchString(policy.PlanID) {
		return ErrSeedIncompatible
	}
	if decodeStrictSeed(ceilingBytes, &ceiling) != nil || ceiling.Schema != CostCeilingSchemaV1 || ceiling.Environment != a.Scope().Environment || ceiling.Currency != "USD" || ceiling.CeilingMicros < 0 || ceiling.EstimatedRunMicros < 0 || !validPrincipal(ceiling.ApprovedBy) || !planIDPattern.MatchString(ceiling.PlanID) {
		return ErrSeedIncompatible
	}
	plan, err := provision.Parse(a.PlanJSON())
	if err != nil {
		return ErrSeedIncompatible
	}
	review, err := plan.Review(at)
	if err != nil {
		return ErrSeedIncompatible
	}
	if policy.SHA256 != review.PolicySHA256 || ceiling.CeilingMicros != review.MonthlyCostCeilingMicros {
		return ErrApprovedPolicyMismatch
	}
	return nil
}
