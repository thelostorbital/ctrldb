// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const subnetRoutesFormat = "--format=json(id,name,selfLink,network,creationTimestamp,destRange,nextHopGateway,nextHopNetwork,priority,tags)"

func subnetRoutesArguments(expected expectedNetworkResource) []string {
	return globalArguments(expected.command, "compute", "routes", "list", "--filter=network=https://www.googleapis.com/compute/v1/"+networkProvider(expected.command.project, "global", "networks", expected.vpc), subnetRoutesFormat)
}

func (client *NetworkClient) readSubnetRouteInventory(ctx context.Context, expected expectedNetworkResource, source, invalidSource string) ([]byte, error) {
	return client.readRouteInventory(ctx, expected, source, invalidSource, true)
}

func (client *NetworkClient) readRouteInventory(ctx context.Context, expected expectedNetworkResource, source, invalidSource string, subnet bool) ([]byte, error) {
	return client.readSelectedRouteInventory(ctx, expected, source, invalidSource, subnet, "")
}

func (client *NetworkClient) readSelectedRouteInventory(ctx context.Context, expected expectedNetworkResource, source, invalidSource string, subnet bool, routeID string) ([]byte, error) {
	if routeID != "" && (!subnet || !validNetworkID(routeID)) {
		return nil, networkError(NetworkFailureUnverified, invalidSource)
	}
	if client == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout {
		return nil, networkError(NetworkFailureProcess, source)
	}
	if client.googleIdentity == nil {
		if routeID != "" {
			return client.run(ctx, globalArguments(expected.command, "compute", "routes", "list", "--filter=id="+routeID, subnetRoutesFormat), source)
		}
		if subnet {
			return client.run(ctx, subnetRoutesArguments(expected), source)
		}
		return client.run(ctx, networkRoutesArguments(expected), source)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: expected.command.account, Project: expected.command.project, ProjectNumber: expected.command.projectNumber}
	identity, err := client.googleIdentity.Read(bounded, target)
	if err != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	common := expected.command
	common.projectNumber = identity.ProjectNumber
	reader := &ReadClient{googleIdentity: client.googleIdentity, commandTimeout: client.commandTimeout}
	var raw []byte
	if routeID != "" {
		target.ProjectNumber = identity.ProjectNumber
		raw, err = client.googleIdentity.selectedProjectRoutes(bounded, target, networkProvider(common.project, "global", "networks", expected.vpc), false, routeID)
	} else if subnet {
		raw, err = reader.readSubnetRoutes(bounded, common, networkProvider(common.project, "global", "networks", expected.vpc))
	} else {
		raw, err = reader.readNetworkRoutes(bounded, common, expected.resource.ProviderID)
	}
	if err != nil {
		var process *googleSubnetRoutesProcessError
		var read *ReadError
		if bounded.Err() == nil && !errors.As(err, &process) && errors.As(err, &read) && read.kind == ReadFailureSchema {
			return nil, networkError(NetworkFailureUnverified, invalidSource)
		}
		return nil, networkError(NetworkFailureProcess, source)
	}
	target.ProjectNumber = identity.ProjectNumber
	final, err := client.googleIdentity.Read(bounded, target)
	if err != nil || final != identity || bounded.Err() != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	return raw, nil
}

// The supported first subnet starts with only the custom network's default
// route. This observation does not confer ownership of that existing route.
func (client *NetworkClient) subnetRouteBaseline(ctx context.Context, expected expectedNetworkResource) ([]networkRouteWire, error) {
	data, err := client.readSubnetRouteInventory(ctx, expected, expected.resource.ID+" route baseline", "subnet route baseline")
	if err != nil {
		return nil, err
	}
	var routes []networkRouteWire
	if decodeNetworkProviderJSON(data, &routes) != nil || len(routes) != 1 || routes[0].CreationTimestamp.IsZero() || routes[0].NextHopNetwork != "" {
		return nil, networkError(NetworkFailureUnverified, "subnet route baseline")
	}
	parent := expected
	parent.resource.ProviderID = networkProvider(expected.command.project, "global", "networks", expected.vpc)
	if _, err := parseCreatedNetworkRoutes(data, parent, NetworkCreationEvidence{InsertTime: time.Time{}, EndTime: client.clock().UTC()}); err != nil {
		return nil, err
	}
	return routes, nil
}

func (client *NetworkClient) observeCreatedSubnetRoutes(ctx context.Context, expected expectedNetworkResource, creation NetworkCreationEvidence, baseline []networkRouteWire) ([]NetworkRouteEvidence, error) {
	data, err := client.readSubnetRouteInventory(ctx, expected, expected.resource.ID+" subnet route", "subnet automatic route evidence")
	if err != nil {
		return nil, err
	}
	return parseCreatedSubnetRoutes(data, expected, creation, baseline)
}

func parseCreatedSubnetRoutes(data []byte, expected expectedNetworkResource, creation NetworkCreationEvidence, baseline []networkRouteWire) ([]NetworkRouteEvidence, error) {
	fail := func() ([]NetworkRouteEvidence, error) {
		return nil, networkError(NetworkFailureUnverified, "subnet automatic route evidence")
	}
	var routes []networkRouteWire
	if len(baseline) != 1 || decodeNetworkProviderJSON(data, &routes) != nil || len(routes) != 2 {
		return fail()
	}
	var added *networkRouteWire
	preserved := false
	for i := range routes {
		route := &routes[i]
		if route.ID == baseline[0].ID {
			if preserved || !sameSubnetBaselineRoute(*route, baseline[0]) {
				return fail()
			}
			preserved = true
		} else {
			if added != nil {
				return fail()
			}
			added = route
		}
	}
	if !preserved || added == nil {
		return fail()
	}
	evidence, err := verifySubnetRoute(*added, expected, creation)
	if err != nil {
		return fail()
	}
	return []NetworkRouteEvidence{evidence}, nil
}

func verifySubnetRoute(route networkRouteWire, expected expectedNetworkResource, creation NetworkCreationEvidence) (NetworkRouteEvidence, error) {
	network := networkProvider(expected.command.project, "global", "networks", expected.vpc)
	providerID := networkProvider(expected.command.project, "global", "routes", route.Name)
	if !validNetworkID(route.ID) || !networkNamePattern.MatchString(route.Name) || !strings.HasPrefix(route.Name, "default-route-") ||
		!computeSelfLinkMatches(route.SelfLink, providerID) || !computeSelfLinkMatches(route.Network, network) || !computeSelfLinkMatches(route.NextHopNetwork, network) ||
		route.Gateway != "" || route.Destination != expected.cidr || route.Priority == nil || *route.Priority != 0 || len(route.Tags) != 0 ||
		route.CreationTimestamp.Before(creation.InsertTime) || route.CreationTimestamp.After(creation.EndTime) {
		return NetworkRouteEvidence{}, networkError(NetworkFailureUnverified, "subnet automatic route identity")
	}
	return NetworkRouteEvidence{IncarnationID: route.ID, Name: route.Name, ProviderID: providerID, CreationTime: route.CreationTimestamp.UTC()}, nil
}

// Compare the complete provider projection, retaining nil versus empty fields.
// Canonical encoding avoids runtime reflection at the production boundary.
func sameSubnetBaselineRoute(a, b networkRouteWire) bool {
	left, leftErr := json.Marshal(a)
	right, rightErr := json.Marshal(b)
	return leftErr == nil && rightErr == nil && bytes.Equal(left, right)
}
