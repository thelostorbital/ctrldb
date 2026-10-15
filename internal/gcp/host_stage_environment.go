// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

// hostStageLifetime bounds one host preparation stage. Every stage call still
// revalidates the original custody; the bound covers live provider latency
// (certificate, host-key and IAP round trips and the release upload), which
// made five minutes too short (2026-10-12).
const hostStageLifetime = 15 * time.Minute

// hostStageEnvironment is what the shared host preparation stages (signed
// installation, data volume, runtime and controller enrollment) need from
// the operation that created and still owns their original VM: its read
// client, records, ownership freshness and full provider revalidation. The
// deployment apply and an isolated restore rehearsal each provide one; the
// stages never reach past it.
type hostStageEnvironment interface {
	// stageClient returns the read client and the pinned SDK runtime.
	stageClient() (*ReadClient, sdkRuntime)
	// stageOperation names the owning operation and its approval scope.
	stageOperation() control.DeploymentOwnershipScope
	stageDirectory() control.StateDirectory
	// stageVM is the original VM identity recorded in stage intents.
	stageVM() ComputeIdentity
	// stageControlRead binds the deployment command preflight to original custody.
	stageControlRead(*deploymentHostInstaller) (*hosttransport.ControlReadTarget, error)
	// stageCurrent rechecks continuous ownership and operation admission.
	stageCurrent(context.Context) bool
	// stageRevalidate performs the full original-custody revalidation of one
	// stage call and returns its evidence expiry.
	stageRevalidate(context.Context, *deploymentHostInstaller) (time.Time, error)
}

func (p *approvedPrivateNetwork) stageClient() (*ReadClient, sdkRuntime) {
	return p.owner.store.read, p.owner.store.runtime
}
func (p *approvedPrivateNetwork) stageOperation() control.DeploymentOwnershipScope {
	return p.owner.storage.gate.approval.Scope()
}
func (p *approvedPrivateNetwork) stageDirectory() control.StateDirectory {
	return p.owner.storage.gate.journal.directory
}
func (p *approvedPrivateNetwork) stageVM() ComputeIdentity { return p.instanceObservation.identity }
func (p *approvedPrivateNetwork) stageCurrent(ctx context.Context) bool {
	return p.current(ctx)
}
func (p *approvedPrivateNetwork) stageRevalidate(ctx context.Context, s *deploymentHostInstaller) (time.Time, error) {
	return p.revalidateHostStage(ctx, s)
}

var _ hostStageEnvironment = (*approvedPrivateNetwork)(nil)

func (p *approvedPrivateNetwork) stageControlRead(s *deploymentHostInstaller) (*hosttransport.ControlReadTarget, error) {
	original := p.owner.store.original
	scope := p.owner.storage.gate.approval.Scope()
	vm := p.instanceObservation.identity
	target := hosttransport.ControlReadTarget{
		Control:    hostlock.Target{Project: original.Identity.Project, ProjectNumber: p.owner.storage.gate.guard.ProjectNumber, Environment: scope.Environment, Bucket: original.Identity.Name, BucketGeneration: fmt.Sprint(original.Generation), BucketCreatedAt: original.TimeCreated},
		InstanceID: vm.ID, Instance: vm.Name, Zone: s.inputs.Zone, ServiceAccount: s.inputs.ServiceAccount,
	}
	if !target.Valid() || target.Control.Project != s.inputs.Project || target.Instance != s.inputs.Instance || target.InstanceID != s.pin.InstanceID || original.TimeCreated.After(p.owner.store.read.clock().UTC()) {
		return nil, errDeploymentHostInstallation
	}
	return &target, nil
}
