// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func (client *NetworkClient) readNetworkObservation(ctx context.Context, expected expectedNetworkResource) ([]byte, error) {
	return client.readSelectedNetworkObservation(ctx, expected, false)
}

func (client *NetworkClient) readSelectedNetworkObservation(ctx context.Context, expected expectedNetworkResource, natsOnly bool) ([]byte, error) {
	source := expected.resource.ID + " observe"
	if natsOnly {
		source = expected.resource.ID + " nats"
		if expected.resource.Kind != bootstrap.ResourceRouter {
			return nil, networkError(NetworkFailureInvalid, source)
		}
	}
	if client == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout {
		return nil, networkError(NetworkFailureProcess, source)
	}
	if client.googleIdentity == nil || (expected.resource.Kind != bootstrap.ResourceNetwork && expected.resource.Kind != bootstrap.ResourceSubnetwork && expected.resource.Kind != bootstrap.ResourceRouter && expected.resource.Kind != bootstrap.ResourceNAT && expected.resource.Kind != bootstrap.ResourceFirewall) {
		return nil, networkError(NetworkFailureProcess, source)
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
	kind := expected.resource.Kind
	if natsOnly {
		kind = bootstrap.ResourceNAT
	}
	switch kind {
	case bootstrap.ResourceNetwork:
		raw, err = client.googleIdentity.namedNetworks(bounded, googleNamedNetworkTarget{Identity: target, Name: expected.resource.Name})
	case bootstrap.ResourceFirewall:
		raw, err = client.googleIdentity.namedFirewalls(bounded, googleNamedFirewallTarget{Identity: target, Name: expected.resource.Name})
	case bootstrap.ResourceNAT:
		// A NAT is read through its original parent's numeric ID, never a
		// replaceable router name; router compensation lists its own NATs.
		router := expected.parentIncarnationID
		if natsOnly {
			router = expected.router
		}
		raw, err = client.googleIdentity.observedNATs(bounded, googleObservedNATTarget{Identity: target, Region: expected.command.region, Name: router})
	case bootstrap.ResourceRouter:
		raw, err = client.googleIdentity.observedRouters(bounded, googleObservedRouterTarget{Identity: target, Region: expected.command.region, Name: expected.resource.Name})
	case bootstrap.ResourceSubnetwork:
		raw, err = client.googleIdentity.namedSubnets(bounded, googleNamedSubnetTarget{Identity: target, Region: expected.command.region, Name: expected.resource.Name})
	}
	if err != nil {
		var process *googleNamedNetworksProcessError
		var subnetProcess *googleNamedSubnetsProcessError
		var routerProcess *googleObservedRoutersProcessError
		var natProcess *googleObservedNATProcessError
		var firewallProcess *googleNamedFirewallsProcessError
		var read *ReadError
		if bounded.Err() == nil && !errors.As(err, &process) && !errors.As(err, &subnetProcess) && !errors.As(err, &routerProcess) && !errors.As(err, &natProcess) && !errors.As(err, &firewallProcess) && errors.As(err, &read) && read.kind == ReadFailureSchema {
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
