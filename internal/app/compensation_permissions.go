// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"fmt"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

// compensationPermissions is the closed permission catalogue implied by the
// sealed compensation clause of each intent kind. It is separate from the
// forward create/update permission list and is supplied explicitly to the
// rollback prover. Unknown and non-compensating kinds fail closed.
func compensationPermissions(intent bootstrap.StepIntent) ([]bootstrap.PermissionRequirement, error) {
	if len(intent.CompensationPermissions) == 0 {
		switch intent.Kind {
		case bootstrap.IntentBootstrapOwner, bootstrap.IntentBootstrapLock, bootstrap.IntentLockAdoption,
			bootstrap.IntentSeedControl, bootstrap.IntentLockContinuity, bootstrap.IntentAuditRetention,
			bootstrap.IntentIsolationGate, bootstrap.IntentLockRelease:
			return nil, fmt.Errorf("%w: intent has no destructive compensation permission set", ErrPermissionRevalidation)
		default:
			return nil, fmt.Errorf("%w: unknown or unbound compensation intent kind", ErrPermissionRevalidation)
		}
	}
	switch intent.Kind {
	case bootstrap.IntentAuditBootstrap, bootstrap.IntentControlBucket, bootstrap.IntentBucketIAM,
		bootstrap.IntentControlPrefix, bootstrap.IntentNetwork, bootstrap.IntentSubnet, bootstrap.IntentNAT,
		bootstrap.IntentFirewall, bootstrap.IntentIdentities, bootstrap.IntentNightlyWipe:
		return append([]bootstrap.PermissionRequirement(nil), intent.CompensationPermissions...), nil
	case bootstrap.IntentBootstrapOwner, bootstrap.IntentBootstrapLock, bootstrap.IntentLockAdoption,
		bootstrap.IntentSeedControl, bootstrap.IntentLockContinuity, bootstrap.IntentAuditRetention,
		bootstrap.IntentIsolationGate, bootstrap.IntentLockRelease:
		return nil, fmt.Errorf("%w: intent has no destructive compensation permission set", ErrPermissionRevalidation)
	default:
		return nil, fmt.Errorf("%w: unknown compensation intent kind", ErrPermissionRevalidation)
	}
}
