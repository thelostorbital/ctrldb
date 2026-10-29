// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func (client *NetworkClient) readDeletionOperations(ctx context.Context, expected expectedNetworkResource, id string) ([]byte, error) {
	source := expected.resource.ID + " deletion operation"
	if client == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout || !validNetworkID(id) || (expected.resource.Kind != bootstrap.ResourceNetwork && expected.resource.Kind != bootstrap.ResourceFirewall) {
		return nil, networkError(NetworkFailureProcess, source)
	}
	if client.googleIdentity == nil {
		return client.run(ctx, globalArguments(expected.command, "compute", "operations", "list", "--global", "--filter=targetId="+id+" AND operationType=delete", networkInsertionFormat), source)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: expected.command.account, Project: expected.command.project, ProjectNumber: expected.command.projectNumber}
	identity, err := client.googleIdentity.Read(bounded, target)
	if err != nil {
		return nil, err
	}
	target.ProjectNumber = identity.ProjectNumber
	raw, err := client.googleIdentity.selectedOperationInventory(bounded, target, googleOperationScope{kind: "global"}, expected.resource.ProviderID, googleOperationSelection{deletionID: id})
	if err != nil {
		return nil, err
	}
	final, err := client.googleIdentity.Read(bounded, target)
	if err != nil || final != identity || bounded.Err() != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	return raw, nil
}
