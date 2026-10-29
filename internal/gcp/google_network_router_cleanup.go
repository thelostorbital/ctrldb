// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
)

func (client *NetworkClient) readNetworkRouterDependencies(ctx context.Context, expected expectedNetworkResource, source string) ([]byte, error) {
	return client.readRouterDependencies(ctx, expected, source, false)
}

func (client *NetworkClient) readRouterDependencies(ctx context.Context, expected expectedNetworkResource, source string, allRouters bool) ([]byte, error) {
	if client == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout {
		return nil, networkError(NetworkFailureProcess, source)
	}
	if client.googleIdentity == nil {
		if allRouters {
			return client.run(ctx, globalArguments(expected.command, "compute", "routers", "list", "--format=json(id,network)"), source)
		}
		return client.run(ctx, globalArguments(expected.command, "compute", "routers", "list", "--filter=network=https://www.googleapis.com/compute/v1/"+expected.resource.ProviderID, "--format=json(id)"), source)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: expected.command.account, Project: expected.command.project, ProjectNumber: expected.command.projectNumber}
	identity, err := client.googleIdentity.Read(bounded, target)
	if err != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	target.ProjectNumber = identity.ProjectNumber
	var raw []byte
	if allRouters {
		raw, err = client.googleIdentity.routerDependencies(bounded, target, "", true)
	} else {
		raw, err = client.googleIdentity.networkRouterDependencies(bounded, target, expected.resource.ProviderID)
	}
	if err != nil {
		var process *googleNetworkRouterDependenciesProcessError
		var read *ReadError
		if bounded.Err() == nil && !errors.As(err, &process) && errors.As(err, &read) && read.kind == ReadFailureSchema {
			if allRouters {
				return nil, networkError(NetworkFailureSchema, "subnet dependency inventory")
			}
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
