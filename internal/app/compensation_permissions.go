// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"fmt"
	"slices"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

// compensationPermissions is the closed permission catalogue implied by the
// sealed compensation clause of each intent kind. It is separate from the
// forward create/update permission list and is supplied explicitly to the
// rollback prover. Unknown and non-compensating kinds fail closed.
func compensationPermissions(intent bootstrap.StepIntent) ([]string, error) {
	var required []string
	switch intent.Kind {
	case bootstrap.IntentAuditBootstrap:
		required = []string{
			"storage.buckets.delete", "storage.buckets.get", "storage.objects.delete", "storage.objects.get", "storage.objects.list",
		}
	case bootstrap.IntentControlBucket:
		required = []string{"storage.buckets.delete", "storage.buckets.get", "storage.objects.list"}
	case bootstrap.IntentBucketIAM, bootstrap.IntentControlPrefix:
		required = []string{"storage.buckets.getIamPolicy", "storage.buckets.setIamPolicy"}
	case bootstrap.IntentNetwork:
		required = []string{"compute.networks.delete", "compute.networks.list"}
	case bootstrap.IntentSubnet:
		required = []string{"compute.subnetworks.delete", "compute.subnetworks.list"}
	case bootstrap.IntentNAT:
		required = []string{"compute.routers.delete", "compute.routers.get", "compute.routers.list", "compute.routers.update"}
	case bootstrap.IntentFirewall:
		required = []string{"compute.firewalls.delete", "compute.firewalls.list"}
	case bootstrap.IntentIdentities:
		required = []string{
			"iam.roles.delete", "iam.roles.get", "iam.roles.update", "iam.serviceAccounts.delete",
			"iam.serviceAccounts.get", "iam.serviceAccounts.setIamPolicy",
			"resourcemanager.projects.getIamPolicy", "resourcemanager.projects.setIamPolicy",
		}
	case bootstrap.IntentNightlyWipe:
		required = []string{"cloudscheduler.jobs.delete", "cloudscheduler.jobs.get", "run.jobs.delete", "run.jobs.get"}
	case bootstrap.IntentBootstrapOwner, bootstrap.IntentBootstrapLock, bootstrap.IntentLockAdoption,
		bootstrap.IntentSeedControl, bootstrap.IntentLockContinuity, bootstrap.IntentAuditRetention,
		bootstrap.IntentIsolationGate, bootstrap.IntentLockRelease:
		return nil, fmt.Errorf("%w: intent has no destructive compensation permission set", ErrPermissionRevalidation)
	default:
		return nil, fmt.Errorf("%w: unknown compensation intent kind", ErrPermissionRevalidation)
	}
	slices.Sort(required)
	return required, nil
}
