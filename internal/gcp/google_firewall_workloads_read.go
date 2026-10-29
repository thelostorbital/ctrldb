// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
)

func (client *NetworkClient) readFirewallWorkloads(ctx context.Context, expected expectedNetworkResource) ([]byte, error) {
	return client.readWorkloadInventory(ctx, expected, false)
}

func (client *NetworkClient) readWorkloadInventory(ctx context.Context, expected expectedNetworkResource, subnet bool) ([]byte, error) {
	kind, format := "firewall", "--format=json(id,networkInterfaces[].network)"
	if subnet {
		kind, format = "subnet", "--format=json(id,networkInterfaces[].subnetwork)"
	}
	source := kind + " workload dependencies"
	if client == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout {
		return nil, networkError(NetworkFailureProcess, source)
	}
	if client.googleIdentity == nil {
		return client.run(ctx, globalArguments(expected.command, "compute", "instances", "list", format), source)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: expected.command.account, Project: expected.command.project, ProjectNumber: expected.command.projectNumber}
	identity, err := client.googleIdentity.Read(bounded, target)
	if err != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	target.ProjectNumber = identity.ProjectNumber
	raw, err := client.googleIdentity.workloadInventory(bounded, target, subnet)
	if err != nil {
		var process *googleFirewallWorkloadsProcessError
		var read *ReadError
		if bounded.Err() == nil && !errors.As(err, &process) && errors.As(err, &read) && read.kind == ReadFailureSchema {
			return nil, networkError(NetworkFailureSchema, kind+" workload inventory")
		}
		return nil, networkError(NetworkFailureProcess, source)
	}
	final, err := client.googleIdentity.Read(bounded, target)
	if err != nil || final != identity || bounded.Err() != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	return raw, nil
}
