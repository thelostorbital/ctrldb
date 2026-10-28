// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "context"

// Keep the same fresh read operation through admission, conflict reconciliation,
// post-change verification and rollback. The mutation remains separately gated.
type iamPolicyRead func(context.Context) (iamPolicy, error)

func (client *IAMClient) legacyPolicyReader(command iamCommand) iamPolicyRead {
	return func(ctx context.Context) (iamPolicy, error) {
		return client.readPolicy(ctx, command)
	}
}

func (client *IAMClient) projectPolicyReader(common commandContext) iamPolicyRead {
	return func(ctx context.Context) (iamPolicy, error) {
		return client.readProjectPolicy(ctx, common)
	}
}

func (client *IAMClient) readProjectPolicy(ctx context.Context, common commandContext) (iamPolicy, error) {
	if client.googleIdentity == nil {
		return client.readPolicy(ctx, iamProjectPolicyGetArguments(common))
	}
	if ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > iamMaxCommandTimeout {
		return iamPolicy{}, iamError(IAMFailureInvalid, iamSchemaProjectPolicyGet)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleProjectPolicyTarget{Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, View: projectPolicyBindings}
	// Do not use ReadClient's policy cache: every reconciliation must observe
	// the current etag and bindings, including after an uncertain set response.
	raw, err := client.googleIdentity.projectPolicyWithLimit(bounded, target, iamStdoutLimit)
	if err != nil || bounded.Err() != nil {
		return iamPolicy{}, iamError(IAMFailureProcess, iamSchemaProjectPolicyGet)
	}
	policy, err := iamParsePolicy(raw)
	if err != nil {
		return iamPolicy{}, iamError(IAMFailureSchema, iamSchemaProjectPolicyGet)
	}
	return policy, nil
}
