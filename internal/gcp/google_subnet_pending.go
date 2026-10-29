// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func googleNumericPendingFilter(id string) string {
	return "(targetId eq " + id + ")(status ne DONE)"
}

func (client *NetworkClient) requireNoNumericSubnetOperations(ctx context.Context, expected expectedNetworkResource, id string) error {
	data, err := client.readNumericSubnetOperations(ctx, expected, id)
	if err != nil || !emptyNetworkInventory(data) {
		return expected.drift("subnet operation remains active or unverified")
	}
	return nil
}

func (client *NetworkClient) readNumericSubnetOperations(ctx context.Context, expected expectedNetworkResource, id string) ([]byte, error) {
	if client == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout || expected.resource.Kind != bootstrap.ResourceSubnetwork || !validNetworkID(id) {
		return nil, networkError(NetworkFailureProcess, "numeric subnet pending operations")
	}
	if client.googleIdentity == nil {
		return client.run(ctx, globalArguments(expected.command, "compute", "operations", "list", networkOperationScope(expected), "--filter=targetId="+id+" AND status!=DONE", "--format=json(id)"), "numeric subnet pending operations")
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: expected.command.account, Project: expected.command.project, ProjectNumber: expected.command.projectNumber}
	identity, err := client.googleIdentity.Read(bounded, target)
	if err != nil {
		return nil, err
	}
	target.ProjectNumber = identity.ProjectNumber
	data, err := client.googleIdentity.selectedOperationInventory(bounded, target, googleOperationScope{kind: "regions", location: expected.command.region}, expected.resource.ProviderID, googleOperationSelection{pendingID: id})
	if err != nil {
		return nil, err
	}
	final, err := client.googleIdentity.Read(bounded, target)
	if err != nil || final != identity || bounded.Err() != nil {
		return nil, networkError(NetworkFailureProcess, "numeric subnet pending operations")
	}
	return data, nil
}
