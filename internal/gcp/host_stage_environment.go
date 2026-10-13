// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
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
