// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
)

func (client *NetworkClient) readCleanupPendingOperations(ctx context.Context, expected expectedNetworkResource, source string) ([]byte, error) {
	if client == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout {
		return nil, networkError(NetworkFailureProcess, source)
	}
	if client.googleIdentity == nil {
		return client.run(ctx, globalArguments(expected.command, "compute", "operations", "list", "--global", "--filter=targetLink=https://www.googleapis.com/compute/v1/"+expected.resource.ProviderID+" AND status!=DONE", "--format=json(id)"), source)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: expected.command.account, Project: expected.command.project, ProjectNumber: expected.command.projectNumber}
	identity, err := client.googleIdentity.Read(bounded, target)
	if err != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	target.ProjectNumber = identity.ProjectNumber
	raw, err := client.googleIdentity.targetPendingOperations(bounded, target, googleOperationScope{kind: "global"}, expected.resource.ProviderID)
	if err != nil {
		var process *googleTargetPendingProcessError
		var read *ReadError
		if bounded.Err() == nil && !errors.As(err, &process) && errors.As(err, &read) && read.kind == ReadFailureSchema {
			return nil, expected.drift("deletion dependencies or operations remain")
		}
		return nil, networkError(NetworkFailureProcess, source)
	}
	final, err := client.googleIdentity.Read(bounded, target)
	if err != nil || final != identity || bounded.Err() != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	return raw, nil
}
