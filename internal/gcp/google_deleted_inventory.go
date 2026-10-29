// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func (client *NetworkClient) readDeletedInventory(ctx context.Context, expected expectedNetworkResource, id string, route bool) ([]byte, error) {
	source := expected.resource.ID + " deletion inventory"
	if client == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout || !validNetworkID(id) || (expected.resource.Kind != bootstrap.ResourceNetwork && expected.resource.Kind != bootstrap.ResourceFirewall) || (route && expected.resource.Kind != bootstrap.ResourceNetwork) {
		return nil, networkError(NetworkFailureProcess, source)
	}
	collection, legacy := googleGlobalNetworks, "networks"
	if expected.resource.Kind == bootstrap.ResourceFirewall {
		collection, legacy = googleGlobalFirewalls, "firewall-rules"
	}
	if route {
		collection, legacy = googleGlobalRoutes, "routes"
	}
	if client.googleIdentity == nil {
		return client.run(ctx, globalArguments(expected.command, "compute", legacy, "list", "--filter=id="+id, "--format=json(id)"), source)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: expected.command.account, Project: expected.command.project, ProjectNumber: expected.command.projectNumber}
	identity, err := client.googleIdentity.Read(bounded, target)
	if err != nil {
		return nil, err
	}
	target.ProjectNumber = identity.ProjectNumber
	raw, err := client.googleIdentity.globalIDInventory(bounded, target, googleGlobalIDSelection{collection: collection, id: id})
	if err != nil {
		return nil, err
	}
	final, err := client.googleIdentity.Read(bounded, target)
	if err != nil || final != identity || bounded.Err() != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	return raw, nil
}
