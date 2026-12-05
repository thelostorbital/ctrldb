// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

// ProveCompensationPermissions refreshes the caller/API context and checks only
// the sealed compensation catalogue. It does not create a cleanup capability.
func (port *BootstrapPermissionPort) ProveCompensationPermissions(ctx context.Context, plan bootstrap.CompiledPlan, step string) (bootstrap.PermissionEvidence, error) {
	if port == nil || ctx == nil || plan.DocumentHash() != port.planHash {
		return bootstrap.PermissionEvidence{}, lifecycleError("compensation permission plan")
	}
	var grants []bootstrap.PermissionGrant
	for _, intent := range plan.Intents() {
		if intent.StepID != step {
			continue
		}
		if intent.Compensation == "" || intent.ExecutingIdentity != domain.IdentityHuman {
			return bootstrap.PermissionEvidence{}, lifecycleError("compensation permission intent")
		}
		for _, permission := range intent.CompensationPermissions {
			grants = append(grants, bootstrap.PermissionGrant{PermissionRequirement: permission, Granted: true})
		}
	}
	if len(grants) == 0 {
		return bootstrap.PermissionEvidence{}, lifecycleError("compensation permission catalogue")
	}
	proof, err := port.read.observePermissionContext(ctx, port.account, port.configuration)
	if err != nil {
		return bootstrap.PermissionEvidence{}, err
	}
	evidence, err := port.iam.proveBootstrapGrantsWithContext(ctx, port.account, port.configuration, proof, grants)
	if err != nil {
		return bootstrap.PermissionEvidence{}, err
	}
	if err := bootstrap.ValidateCompensationPermissionEvidence(plan, step, evidence, port.iam.clock().UTC()); err != nil {
		return bootstrap.PermissionEvidence{}, lifecycleError("compensation permission admission")
	}
	return evidence, nil
}
