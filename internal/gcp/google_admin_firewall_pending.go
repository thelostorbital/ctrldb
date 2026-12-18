// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

// Pending observations retain the original short duplicate window and are
// invalidated by every non-lock mutation. Resource absence remains fresh.
func (c *ReadClient) readAdministrativeFirewallPending(ctx context.Context, common commandContext, name string) ([]byte, error) {
	scope := googleOperationScope{kind: "global"}
	resource := "projects/" + common.project + "/global/firewalls/" + name
	if c == nil || ctx == nil || ctx.Err() != nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout || !iamHumanAccountPattern.MatchString(common.account) || !validNetworkID(common.projectNumber) || !validGooglePendingTarget(common.project, scope, resource) {
		return nil, googleTargetPendingOperationsFailure()
	}
	target := struct {
		Identity googleIdentityTarget
		Name     string
	}{googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, name}
	result, err := c.reusedReadFor(ctx, "google-administrative-firewall-pending", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.targetPendingOperations(bounded, target.Identity, scope, resource)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}
