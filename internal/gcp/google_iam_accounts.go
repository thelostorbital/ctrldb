// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "context"

func (client *IAMClient) readAccountList(ctx context.Context, common commandContext) ([]byte, error) {
	if client.googleIdentity == nil {
		return client.run(ctx, iamCommand{schemaServiceAccounts, globalArguments(common, "iam", "service-accounts", "list", "--format=json(email,projectId,uniqueId)"), nil}, true)
	}
	if ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > iamMaxCommandTimeout {
		return nil, iamError(IAMFailureInvalid, schemaServiceAccounts)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	// Admission, T8 verification and deletion polling require fresh numeric IDs.
	raw, err := client.googleIdentity.serviceAccounts(bounded, googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber})
	if err != nil || bounded.Err() != nil || len(raw) > iamStdoutLimit {
		return nil, iamError(IAMFailureProcess, schemaServiceAccounts)
	}
	return raw, nil
}
