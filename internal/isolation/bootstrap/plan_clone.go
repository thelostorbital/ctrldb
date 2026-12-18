// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"slices"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

// Copy the already validated review value without decoding/redacting it again.
// This does not validate a plan or cache any permission/provider observation.
// Every mutable collection and optional value is detached from the sealed plan.
func clonePlan(plan domain.Plan) domain.Plan {
	plan.Intent = copyOptional(plan.Intent)
	plan.Resources = slices.Clone(plan.Resources)
	plan.Preconditions = slices.Clone(plan.Preconditions)
	plan.Permissions = slices.Clone(plan.Permissions)
	plan.Steps = slices.Clone(plan.Steps)
	for i := range plan.Steps {
		plan.Steps[i].Targets = slices.Clone(plan.Steps[i].Targets)
	}
	plan.Cost.Items = slices.Clone(plan.Cost.Items)
	plan.Cost.Incremental = copyOptional(plan.Cost.Incremental)
	plan.Cost.Assumptions = slices.Clone(plan.Cost.Assumptions)
	plan.Cost.Unpriced = slices.Clone(plan.Cost.Unpriced)
	plan.Cost.Budget.CeilingUSD = copyOptional(plan.Cost.Budget.CeilingUSD)
	plan.ExposureControls = copyOptional(plan.ExposureControls)
	if controls := plan.ExposureControls; controls != nil {
		controls.Targets = slices.Clone(controls.Targets)
		controls.Sources = slices.Clone(controls.Sources)
		controls.Ports = slices.Clone(controls.Ports)
		controls.ExpiresAt = copyOptional(controls.ExpiresAt)
		controls.ReviewAt = copyOptional(controls.ReviewAt)
	}
	plan.Protection = slices.Clone(plan.Protection)
	plan.Rollback.Assets = slices.Clone(plan.Rollback.Assets)
	for i := range plan.Rollback.Assets {
		asset := &plan.Rollback.Assets[i]
		asset.Protects = slices.Clone(asset.Protects)
		asset.RestoreTo = copyOptional(asset.RestoreTo)
	}
	plan.Verification = slices.Clone(plan.Verification)
	return plan
}
func copyOptional[T any](value *T) *T {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}
