// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"time"
)

// DuringDeploymentHostInstallation keeps the ORIGINAL owner continuously
// observed while the concrete provider installs the approved host release.
// The callback must separately establish current permissions, original VM
// custody, exact artifact bytes and durable dispatch/readback records.
func DuringDeploymentHostInstallation(ctx context.Context, owner *DeploymentOwnership, approval DeploymentApproval, grant DeploymentHostAccessEvidence, until time.Time, work func(context.Context) error) (OwnershipEvidence, error) {
	fail := func() (OwnershipEvidence, error) {
		return OwnershipEvidence{}, invalidBootstrapRecord("host installation requires original completed host grant and current consent")
	}
	if ctx == nil || ctx.Err() != nil || owner == nil || owner.clock == nil || work == nil || grant.step == nil || grant.step.owner != owner || grant.step.schema != "DeploymentHostReadBinding" || grant.step.scope != approval.Scope() || len(grant.JSON()) == 0 {
		return fail()
	}
	now := owner.clock().UTC()
	if !approval.ValidAt(now) || !now.Before(until) || until.After(approval.ValidUntil()) {
		return fail()
	}
	plan, err := approval.ReviewedPlan()
	if err != nil {
		return fail()
	}
	if _, err := plan.HostBootstrap(now); err != nil {
		return fail()
	}
	before := grant.JSON()
	evidence, err := owner.duringWork(ctx, until, func(callCtx context.Context) error {
		if !approval.ValidAt(owner.clock().UTC()) || !bytes.Equal(before, grant.JSON()) {
			return invalidBootstrapRecord("host installation predecessor changed")
		}
		return work(callCtx)
	})
	if err != nil {
		return OwnershipEvidence{}, err
	}
	if !approval.ValidAt(owner.clock().UTC()) || !bytes.Equal(before, grant.JSON()) {
		return fail()
	}
	return evidence, nil
}
