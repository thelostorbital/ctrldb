// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "context"

const googleNetworkRoutesProjection = "items(id,name,selfLink,network,creationTimestamp,destRange,nextHopGateway,priority,tags),nextPageToken,warning(code)"

func (c *ReadClient) readNetworkRoutes(ctx context.Context, common commandContext, network string) ([]byte, error) {
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	if c == nil || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(target.Account) || !iamProjectIDPattern.MatchString(target.Project) || !validNetworkID(target.ProjectNumber) || !validGoogleSubnetRouteNetwork(target.Project, network) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleSubnetRoutesFailure()
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "network route inventory", globalArguments(common, "compute", "routes", "list", "--filter=network=https://www.googleapis.com/compute/v1/"+network, networkRoutesFormat))
	}
	return c.googleIdentity.projectRoutes(bounded, target, network, true)
}
