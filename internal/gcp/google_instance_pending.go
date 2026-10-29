// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

// Pending observations retain the original short duplicate window and are
// invalidated by every non-lock mutation. Resource absence uses the same duplicate window.
func (c *ReadClient) readInstancePending(ctx context.Context, common commandContext, name string) ([]byte, error) {
	zone := common.zone
	scope := googleOperationScope{kind: "zones", location: zone}
	resource := "projects/" + common.project + "/zones/" + zone + "/instances/" + name
	if c == nil || ctx == nil || ctx.Err() != nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout || !iamHumanAccountPattern.MatchString(common.account) || !validNetworkID(common.projectNumber) || !validGooglePendingTarget(common.project, scope, resource) {
		return nil, googleTargetPendingOperationsFailure()
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "VM absence", globalArguments(common, "compute", "operations", "list", "--zones="+zone, "--filter=targetLink=https://www.googleapis.com/compute/v1/"+resource+" AND status!=DONE", "--format=json(id,status)"))
	}
	target := struct {
		Identity googleIdentityTarget
		Name     string
		Zone     string
	}{googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, name, zone}
	result, err := c.reusedReadFor(ctx, "google-instance-pending", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.targetPendingOperations(bounded, target.Identity, scope, resource)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}
