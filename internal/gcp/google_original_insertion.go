// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func (client *NetworkClient) readOriginalInsertionInventory(ctx context.Context, expected expectedNetworkResource, operationID string) ([]byte, error) {
	source := expected.resource.ID + " original insertion"
	if client == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout {
		return nil, networkError(NetworkFailureProcess, source)
	}
	if client.googleIdentity == nil {
		return client.run(ctx, globalArguments(expected.command, "compute", "operations", "list", networkOperationScope(expected), "--filter=id="+operationID, networkInsertionFormat), source)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: expected.command.account, Project: expected.command.project, ProjectNumber: expected.command.projectNumber}
	identity, err := client.googleIdentity.Read(bounded, target)
	if err != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	target.ProjectNumber = identity.ProjectNumber
	scope := googleOperationScope{kind: "global"}
	if expected.resource.Kind == bootstrap.ResourceSubnetwork || expected.resource.Kind == bootstrap.ResourceRouter {
		scope = googleOperationScope{kind: "regions", location: expected.command.region}
	}
	raw, err := client.googleIdentity.originalInsertionOperations(bounded, target, scope, expected.resource.ProviderID, operationID)
	if err != nil {
		var process *googleTargetPendingProcessError
		var read *ReadError
		if bounded.Err() == nil && !errors.As(err, &process) && errors.As(err, &read) && read.kind == ReadFailureSchema {
			return nil, networkError(NetworkFailureUnverified, source)
		}
		return nil, networkError(NetworkFailureProcess, source)
	}
	final, err := client.googleIdentity.Read(bounded, target)
	if err != nil || final != identity || bounded.Err() != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	return raw, nil
}
