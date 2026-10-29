// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "context"

// Read only the original parent's identity fields. Full network profile fields
// must not leak into the strict four-field subnet custody comparison.
func (c *ReadClient) readOriginalSubnetParent(ctx context.Context, common commandContext, id string) ([]byte, error) {
	target := googleOriginalNetworkTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, id}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errSubnetInsert
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "subnet baseline parent", globalArguments(common, "compute", "networks", "describe", id, "--format=json("+submittedSubnetParentFields+")"))
	}
	return c.googleIdentity.originalNetworkWithProjection(bounded, target, googleSubnetParentProjection)
}
