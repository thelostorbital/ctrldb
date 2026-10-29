// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "context"

func (c *ReadClient) readTargetPendingOperations(ctx context.Context, common commandContext, scope googleOperationScope, resource string) ([]byte, error) {
	if (scope.kind != "global" && scope.kind != "regions") || c == nil || ctx == nil || ctx.Err() != nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout || !validNetworkID(common.projectNumber) || !validGooglePendingTarget(common.project, scope, resource) {
		return nil, googleTargetPendingOperationsFailure()
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		flag := "--global"
		if scope.kind == "regions" {
			flag = "--regions=" + scope.location
		}
		return c.run(bounded, "target pending operations", globalArguments(common, "compute", "operations", "list", flag, "--filter=targetLink=https://www.googleapis.com/compute/v1/"+resource+" AND status!=DONE", "--format=json(id,status)"))
	}
	return c.googleIdentity.targetPendingOperations(bounded, googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, scope, resource)
}
