// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
)

func (client *NetworkClient) requireOriginalSubnetRoute(ctx context.Context, expected expectedNetworkResource, proof NetworkCreationEvidence) error {
	original := proof.Routes[0]
	if !validNetworkID(original.IncarnationID) {
		return networkError(NetworkFailureUnverified, "subnet original route identity")
	}
	data, err := client.readSelectedRouteInventory(ctx, expected, "subnet original route", "subnet original route inventory", true, original.IncarnationID)
	if err != nil {
		return err
	}
	var routes []networkRouteWire
	if decodeNetworkProviderJSON(data, &routes) != nil || len(routes) != 1 {
		return networkError(NetworkFailureUnverified, "subnet original route inventory")
	}
	current, err := verifySubnetRoute(routes[0], expected, proof)
	if err != nil || current != original {
		return networkError(NetworkFailureUnverified, "subnet original route changed")
	}
	return nil
}

// Dependency lists are exhaustive across the project, without server filters
// or limits. Provider rejection of an in-use subnet also protects dependencies
// added concurrently. Only the recorded subnet ID is ever a delete selector.
func (client *NetworkClient) requireNoSubnetDependents(ctx context.Context, expected expectedNetworkResource) error {
	if err := client.requireNoSubnetWorkloads(ctx, expected); err != nil {
		return err
	}
	for _, kind := range []string{"addresses", "forwarding-rules", "routers"} {
		format := "--format=json(id,subnetwork)"
		if kind == "routers" {
			format = "--format=json(id,network)"
		}
		var data []byte
		var err error
		switch kind {
		case "addresses":
			data, err = client.readSubnetAddressDependencies(ctx, expected)
		case "forwarding-rules":
			data, err = client.readSubnetReferenceDependencies(ctx, expected, true)
		default:
			data, err = client.run(ctx, globalArguments(expected.command, "compute", kind, "list", format), "subnet dependencies")
		}
		if err != nil {
			return err
		}
		var items []struct {
			ID         string `json:"id"`
			Subnetwork string `json:"subnetwork"`
			Network    string `json:"network"`
		}
		if decodeNetworkProviderJSON(data, &items) != nil || items == nil {
			return networkError(NetworkFailureSchema, "subnet dependency inventory")
		}
		seen := make(map[string]bool, len(items))
		for _, item := range items {
			if !validNetworkID(item.ID) || seen[item.ID] {
				return networkError(NetworkFailureSchema, "subnet dependency identity")
			}
			seen[item.ID] = true
			if kind == "routers" {
				if !validFirewallWorkloadNetwork(item.Network) {
					return networkError(NetworkFailureSchema, "subnet router network")
				}
				if computeSelfLinkMatches(item.Network, networkProvider(expected.command.project, "global", "networks", expected.vpc)) {
					return expected.drift("subnet network still has a router")
				}
			} else if item.Subnetwork != "" {
				if !validSubnetDependencyLink(item.Subnetwork) {
					return networkError(NetworkFailureSchema, "subnet dependency reference")
				}
				if computeSelfLinkMatches(item.Subnetwork, expected.resource.ProviderID) {
					return expected.drift("subnet dependency remains")
				}
			}
		}
	}
	return nil
}

func (client *NetworkClient) requireNoSubnetWorkloads(ctx context.Context, expected expectedNetworkResource) error {
	data, err := client.readWorkloadInventory(ctx, expected, true)
	if err != nil {
		return err
	}
	var instances []struct {
		ID         string `json:"id"`
		Interfaces []struct {
			Subnetwork string `json:"subnetwork"`
		} `json:"networkInterfaces"`
	}
	if decodeNetworkProviderJSON(data, &instances) != nil || instances == nil {
		return networkError(NetworkFailureSchema, "subnet workload inventory")
	}
	seen := make(map[string]bool, len(instances))
	for _, instance := range instances {
		if !validNetworkID(instance.ID) || seen[instance.ID] || len(instance.Interfaces) == 0 {
			return networkError(NetworkFailureSchema, "subnet workload identity")
		}
		seen[instance.ID] = true
		for _, nic := range instance.Interfaces {
			if !validSubnetDependencyLink(nic.Subnetwork) {
				return networkError(NetworkFailureSchema, "subnet workload reference")
			}
			if computeSelfLinkMatches(nic.Subnetwork, expected.resource.ProviderID) {
				return expected.drift("subnet still has workloads")
			}
		}
	}
	return nil
}

func validSubnetDependencyLink(link string) bool {
	path := strings.TrimPrefix(strings.TrimPrefix(link, "https://www.googleapis.com/compute/v1/"), "https://compute.googleapis.com/compute/v1/")
	parts := strings.Split(path, "/")
	return len(parts) == 6 && parts[0] == "projects" && networkNamePattern.MatchString(parts[1]) && parts[2] == "regions" && networkRegionPattern.MatchString(parts[3]) && parts[4] == "subnetworks" && networkNamePattern.MatchString(parts[5]) && computeSelfLinkMatches(link, path)
}
