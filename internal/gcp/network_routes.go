// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"time"
)

const networkRoutesFormat = "--format=json(id,name,selfLink,network,creationTimestamp,destRange,nextHopGateway,priority,tags)"

// NetworkRouteEvidence records the automatically generated route removed by
// network deletion. It is a dependency of the original network incarnation,
// not permission to delete any later route that shares its name or network.
type NetworkRouteEvidence struct {
	IncarnationID string
	Name          string
	ProviderID    string
	CreationTime  time.Time
}

type networkRouteWire struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	SelfLink          string    `json:"selfLink"`
	Network           string    `json:"network"`
	CreationTimestamp time.Time `json:"creationTimestamp"`
	Destination       string    `json:"destRange"`
	Gateway           string    `json:"nextHopGateway"`
	NextHopNetwork    string    `json:"nextHopNetwork,omitempty"`
	Priority          *uint64   `json:"priority"`
	Tags              []string  `json:"tags"`
}

func networkRoutesArguments(expected expectedNetworkResource) []string {
	return globalArguments(expected.command, "compute", "routes", "list",
		"--filter=network=https://www.googleapis.com/compute/v1/"+expected.resource.ProviderID, networkRoutesFormat)
}

func (client *NetworkClient) observeCreatedNetworkRoutes(ctx context.Context, expected expectedNetworkResource, creation NetworkCreationEvidence) ([]NetworkRouteEvidence, error) {
	data, err := client.run(ctx, networkRoutesArguments(expected), expected.resource.ID+" routes")
	if err != nil {
		return nil, err
	}
	return parseCreatedNetworkRoutes(data, expected, creation)
}

func parseCreatedNetworkRoutes(data []byte, expected expectedNetworkResource, creation NetworkCreationEvidence) ([]NetworkRouteEvidence, error) {
	var routes []networkRouteWire
	// The supported custom IPv4 network creates exactly one default route.
	// Additional routes, missing routes, and ambiguous shapes require review.
	if err := decodeNetworkProviderJSON(data, &routes); err != nil || len(routes) != 1 {
		return nil, networkError(NetworkFailureUnverified, expected.resource.ID+" route inventory")
	}
	route := routes[0]
	providerID := networkProvider(expected.command.project, "global", "routes", route.Name)
	if !validNetworkID(route.ID) || !networkNamePattern.MatchString(route.Name) || !strings.HasPrefix(route.Name, "default-route-") ||
		!computeSelfLinkMatches(route.SelfLink, providerID) || !computeSelfLinkMatches(route.Network, expected.resource.ProviderID) ||
		!computeSelfLinkMatches(route.Gateway, networkProvider(expected.command.project, "global", "gateways", "default-internet-gateway")) ||
		route.NextHopNetwork != "" || route.Destination != "0.0.0.0/0" || route.Priority == nil || *route.Priority != 1000 || len(route.Tags) != 0 ||
		route.CreationTimestamp.Before(creation.InsertTime) || route.CreationTimestamp.After(creation.EndTime) {
		return nil, networkError(NetworkFailureUnverified, expected.resource.ID+" automatic route identity")
	}
	return []NetworkRouteEvidence{{IncarnationID: route.ID, Name: route.Name, ProviderID: providerID, CreationTime: route.CreationTimestamp.UTC()}}, nil
}
