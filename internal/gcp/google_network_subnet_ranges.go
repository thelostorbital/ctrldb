// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
)

func (client *NetworkClient) readCurrentSubnetInventory(ctx context.Context, expected expectedNetworkResource) ([]byte, error) {
	source := expected.resource.ID + " subnet ranges"
	if client == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout {
		return nil, networkError(NetworkFailureProcess, source)
	}
	if client.googleIdentity == nil {
		return client.run(ctx, allSubnetObserveArguments(expected.command), source)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: expected.command.account, Project: expected.command.project, ProjectNumber: expected.command.projectNumber}
	identity, err := client.googleIdentity.Read(bounded, target)
	if err != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	target.ProjectNumber = identity.ProjectNumber
	raw, err := client.googleIdentity.subnets(bounded, target)
	if err != nil {
		var process *googleSubnetsProcessError
		var read *ReadError
		if bounded.Err() == nil && !errors.As(err, &process) && errors.As(err, &read) && read.kind == ReadFailureSchema {
			return nil, networkError(NetworkFailureSchema, source)
		}
		return nil, networkError(NetworkFailureProcess, source)
	}
	final, err := client.googleIdentity.Read(bounded, target)
	if err != nil || final != identity || bounded.Err() != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	return raw, nil
}
