// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import "context"

// DeploymentInstanceEvidence is original in-process completion custody. It
// cannot be reconstructed from saved records or authorize cleanup.
type DeploymentInstanceEvidence struct {
	step *deploymentNetworkResourceStep
}

func (e DeploymentInstanceEvidence) JSON() []byte { return e.step.JSON() }

func CreateDeploymentInstance(ctx context.Context, o DeploymentRouterOptions, disks DeploymentDiskEvidence) (DeploymentInstanceEvidence, []byte, error) {
	fail := func() (DeploymentInstanceEvidence, []byte, error) {
		return DeploymentInstanceEvidence{}, nil, invalidBootstrapRecord("original VM prerequisites required")
	}
	if ctx == nil || ctx.Err() != nil || o.Owner == nil || o.Clock == nil || disks.step == nil || disks.step.owner != o.Owner || disks.step.firewall == nil || disks.step.request.ResourceID != "data-disk" || len(disks.JSON()) == 0 || !o.Approval.ValidAt(o.Clock().UTC()) || o.Approval.Scope() != disks.step.scope {
		return fail()
	}
	plan, err := o.Approval.ReviewedPlan()
	if err != nil {
		return fail()
	}
	request, err := plan.InstanceRequest(o.Clock().UTC())
	if err != nil {
		return fail()
	}
	firewall := disks.step.firewall
	step, err := newDeploymentNetworkResourceStep(o.Owner, firewall.parent, firewall, request.ResourceRequest(), o.Directory, o.Provider, o.Clock, disks)
	if err != nil {
		return DeploymentInstanceEvidence{}, nil, err
	}
	raw, err := step.Execute(ctx)
	if err != nil {
		return DeploymentInstanceEvidence{}, raw, err
	}
	return DeploymentInstanceEvidence{step}, raw, nil
}
