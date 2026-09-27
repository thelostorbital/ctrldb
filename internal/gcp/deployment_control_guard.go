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
