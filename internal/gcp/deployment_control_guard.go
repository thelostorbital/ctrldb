// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// This prerequisite assumes trusted provider administrators preserve the guard
// during the operation. It detects observed drift, not a privileged change and
// restoration between reads. It grants neither creation custody nor permission
// to write, delete, replace or adopt a bucket. No saved document reconstructs it.
func (c *ReadClient) observeGuardedDeploymentControlAccess(ctx context.Context, a control.DeploymentApproval, original control.BucketDescriptor, guard deploymentDeletionGuardRequest) (deploymentControlAccess, error) {
	guard.Original = bytes.Clone(guard.Original)
	return c.observeDeploymentControlAccessWithGuard(ctx, a, original, &guard)
}

func (v deploymentControlAccess) guardedFor(a control.DeploymentApproval, original control.BucketDescriptor, guard deploymentDeletionGuardRequest, at time.Time) bool {
	raw, err := parseDeploymentDeletionGuard(guard.Original, guard, at)
	return err == nil && v.freshFor(a, original, at) && guard.Account == v.scope.Account && guard.Project == v.scope.Project && guard.ProjectNumber == v.projectNumber && v.guardSHA256 != "" && v.guardSHA256 == backupHash(raw)
}

func deploymentControlDeletionProbes(guard deploymentDeletionGuardRequest, original control.BucketDescriptor) []backupAccessProbe {
	project := "projects/" + guard.Project
	bucket := "projects/_/buckets/" + original.Identity.Name
	return []backupAccessProbe{
		{Probe: IAMProbe{StepID: "deployment-ownership", Principal: guard.Account, Permission: "resourcemanager.projects.delete", FullResourceName: "//cloudresourcemanager.googleapis.com/" + project, ResourceName: project, ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com"}, Expectation: backupAccessDenied},
		{Probe: IAMProbe{StepID: "deployment-ownership", Principal: guard.Account, Permission: "storage.buckets.delete", FullResourceName: "//storage.googleapis.com/" + bucket, ResourceName: bucket, ResourceType: "storage.googleapis.com/Bucket", ResourceService: "storage.googleapis.com"}, Expectation: backupAccessDenied},
	}
}

// Carry the admitted original guard through subsequent lock reads, including
// the store's post-write readback. A partial guard binding cannot downgrade to
// an ordinary identity snapshot. This does not renew permission evidence.
func (c *ReadClient) readControlAccessIdentity(ctx context.Context, runtime sdkRuntime, a control.DeploymentApproval, access deploymentControlAccess, common commandContext) (commandContext, error) {
	if access.guardSHA256 == "" {
		if access.guard.Account != "" || access.guard.Project != "" || access.guard.ProjectNumber != "" || access.guard.PolicyID != "" || len(access.guard.Original) != 0 {
			return commandContext{}, errDeploymentLockInsert
		}
		identity, _, err := c.readSDKIdentity(ctx, runtime, common)
		return identity, err
	}
	if !access.guardedFor(a, access.original, access.guard, c.clock().UTC()) {
		return commandContext{}, errDeploymentLockInsert
	}
	identity, current, err := c.readSDKGuardedIdentity(ctx, runtime, common, access.guard)
	if err != nil || backupHash(current) != access.guardSHA256 {
		return commandContext{}, errDeploymentLockInsert
	}
	return identity, nil
}
