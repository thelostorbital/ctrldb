// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import "context"

// DeploymentHostAccessEvidence retains the completed role/binding journals and
// original VM predecessor. It is neither installation nor cleanup authority.
type DeploymentHostAccessEvidence struct {
	step *deploymentNetworkResourceStep
}

func (e DeploymentHostAccessEvidence) JSON() []byte { return e.step.JSON() }

// UploadDeploymentBootstrapExecutable uploads the reviewed ctrldb-bootstrap
// executable after the original VM; the VM's first-boot script fetches it.
func UploadDeploymentBootstrapExecutable(ctx context.Context, o DeploymentRouterOptions, vm DeploymentInstanceEvidence) (DeploymentHostAccessEvidence, []byte, error) {
	if vm.step == nil || len(vm.JSON()) == 0 {
		return DeploymentHostAccessEvidence{}, nil, invalidBootstrapRecord("original completed VM required")
	}
	s, raw, err := createDeploymentNetworkResource(ctx, o, vm.step.parent, vm.step, "bootstrap-object")
	return DeploymentHostAccessEvidence{s}, raw, err
}

func CreateDeploymentHostReadRole(ctx context.Context, o DeploymentRouterOptions, object DeploymentHostAccessEvidence) (DeploymentHostAccessEvidence, []byte, error) {
	if object.step == nil || object.step.schema != "DeploymentBootstrapObject" || len(object.JSON()) == 0 {
		return DeploymentHostAccessEvidence{}, nil, invalidBootstrapRecord("original uploaded bootstrap executable required")
	}
	s, raw, err := createDeploymentNetworkResource(ctx, o, object.step.parent, object.step, "host-read-role")
	return DeploymentHostAccessEvidence{s}, raw, err
}
func GrantDeploymentHostReads(ctx context.Context, o DeploymentRouterOptions, role DeploymentHostAccessEvidence) (DeploymentHostAccessEvidence, []byte, error) {
	if role.step == nil || role.step.schema != "DeploymentHostReadRole" || len(role.JSON()) == 0 {
		return DeploymentHostAccessEvidence{}, nil, invalidBootstrapRecord("original completed host read role required")
	}
	s, raw, err := createDeploymentNetworkResource(ctx, o, role.step.parent, role.step, "host-read-binding")
	return DeploymentHostAccessEvidence{s}, raw, err
}
