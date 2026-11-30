// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "context"

func (client *IAMClient) readRoleList(ctx context.Context, common commandContext) ([]byte, error) {
	if client.googleIdentity == nil {
		return client.run(ctx, iamCommand{schemaRoles, globalArguments(common, "iam", "roles", "list", "--show-deleted", "--format=json(name,deleted)"), nil}, true)
	}
	if ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > iamMaxCommandTimeout {
		return nil, iamError(IAMFailureInvalid, schemaRoles)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	// Apply admission and each rollback deletion need a fresh complete list.
	// Invoke the existing typed adapter directly, without ReadClient reuse.
	raw, err := client.googleIdentity.customRoles(bounded, googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber})
	if err != nil || bounded.Err() != nil || len(raw) > iamStdoutLimit {
		return nil, iamError(IAMFailureProcess, schemaRoles)
	}
	return raw, nil
}
