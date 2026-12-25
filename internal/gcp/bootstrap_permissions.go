// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

// BootstrapPermissionPort refreshes identity/API evidence and evaluates the exact sealed
// step catalogue. It neither mutates resources nor extends plan approval.
type BootstrapPermissionPort struct {
	read          *ReadClient
	iam           *IAMClient
	configuration config.HarnessConfiguration
	account       string
	planHash      string
}

var _ control.BootstrapPermissionProver = (*BootstrapPermissionPort)(nil)

func NewBootstrapPermissionPort(read *ReadClient, iam *IAMClient, configuration config.HarnessConfiguration, plan bootstrap.CompiledPlan) (*BootstrapPermissionPort, error) {
	if read == nil || iam == nil || plan.DocumentHash() == "" ||
		!lifecycleConfigurationMatches(plan.DesiredState(), configuration, plan.Plan().Principal) {
		return nil, lifecycleError("permission port options")
	}
	return &BootstrapPermissionPort{read: read, iam: iam, configuration: configuration, account: plan.Plan().Principal, planHash: plan.DocumentHash()}, nil
}

func (port *BootstrapPermissionPort) ProveStepPermissions(ctx context.Context, plan bootstrap.CompiledPlan, step string) (bootstrap.PermissionEvidence, error) {
	if port == nil || ctx == nil || plan.DocumentHash() != port.planHash {
		return bootstrap.PermissionEvidence{}, lifecycleError("permission port plan")
	}
	found := false
	for _, intent := range plan.Intents() {
		if intent.StepID == step {
			found = true
			break
		}
	}
	if !found {
		return bootstrap.PermissionEvidence{}, lifecycleError("permission port step")
	}
	proof, err := port.read.observePermissionContext(ctx, port.account, port.configuration)
	if err != nil {
		return bootstrap.PermissionEvidence{}, err
	}
	return port.iam.proveBootstrapStepPermissionsWithContext(ctx, port.account, port.configuration, proof, plan, step)
}
