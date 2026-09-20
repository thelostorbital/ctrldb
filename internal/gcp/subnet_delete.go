// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

func (client *NetworkClient) deleteRecordedSubnet(ctx context.Context, item compensableNetworkResource, authorize func() error) (*NetworkDeletionEvidence, error) {
	expected := item.expected
	proof := item.record.CreationEvidence
	if proof == nil || proof.IncarnationID != item.record.IncarnationID || !validNetworkID(proof.IncarnationID) || !validNetworkID(proof.OperationID) || !networkNamePattern.MatchString(proof.OperationName) || len(proof.Routes) != 1 || proof.InsertTime.IsZero() || proof.CreationTime.IsZero() || proof.EndTime.Before(proof.CreationTime) || proof.EndTime.After(client.clock().UTC()) {
		return nil, networkError(NetworkFailureUnsupported, "subnet cleanup requires original creation evidence")
	}
	if err := client.verifyOriginalNetworkInsertion(ctx, expected, proof); err != nil {
		return nil, err
	}
	if err := client.requireOriginalSubnetRoute(ctx, expected, *proof); err != nil {
		return nil, err
	}
	if err := client.requireNoSubnetDependents(ctx, expected); err != nil {
		return nil, err
	}
	pending := globalArguments(expected.command, "compute", "operations", "list", networkOperationScope(expected), "--filter=targetId="+proof.IncarnationID+" AND status!=DONE", "--format=json(id)")
	data, err := client.run(ctx, pending, "subnet pending operations")
	if err != nil {
		return nil, err
	}
	if !emptyNetworkInventory(data) {
		return nil, expected.drift("subnet operation remains active")
	}
	observed, err := client.observe(ctx, expected, false)
	if err != nil {
		return nil, err
	}
	if !observed.present || observed.incarnationID != proof.IncarnationID {
		return nil, expected.drift("subnet changed before deletion")
	}
	if err := authorize(); err != nil {
		return nil, err
	}
	started := client.clock().UTC()
	result, err := client.boundary.Run(ctx, runner.Request{Executable: client.executable, Arguments: globalArguments(expected.command, "compute", "networks", "subnets", "delete", proof.IncarnationID, "--region="+expected.command.region, "--format=json"), Environment: append([]runner.EnvironmentVariable(nil), client.environment...), Timeout: client.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit})
	if err != nil || result.ExitCode != 0 {
		return nil, networkMutationError(NetworkFailureProcess, "subnet delete outcome requires investigation", domain.MutationUnknown)
	}
	args := globalArguments(expected.command, "compute", "operations", "list", networkOperationScope(expected), "--filter=targetId="+proof.IncarnationID+" AND operationType=delete", networkInsertionFormat)
	data, err = client.run(ctx, args, "subnet deletion operation")
	if err != nil {
		return nil, networkMutationError(NetworkFailureUnverified, "subnet deletion operation", domain.MutationUnknown)
	}
	deletion, err := verifyNetworkDeletion(data, expected, proof.IncarnationID, started, client.clock().UTC())
	if err != nil {
		return nil, err
	}
	for _, query := range [][]string{
		globalArguments(expected.command, "compute", "networks", "subnets", "list", "--regions="+expected.command.region, "--filter=id="+proof.IncarnationID, "--format=json(id)"),
		globalArguments(expected.command, "compute", "routes", "list", "--filter=id="+proof.Routes[0].IncarnationID, "--format=json(id)"),
	} {
		data, err := client.run(ctx, query, "subnet deletion inventory")
		if err != nil || !emptyNetworkInventory(data) {
			return deletion, networkMutationError(NetworkFailureUnverified, "subnet deletion inventory", domain.MutationOccurred)
		}
	}
	return deletion, nil
}

func (client *NetworkClient) requireOriginalSubnetRoute(ctx context.Context, expected expectedNetworkResource, proof NetworkCreationEvidence) error {
	original := proof.Routes[0]
	if !validNetworkID(original.IncarnationID) {
		return networkError(NetworkFailureUnverified, "subnet original route identity")
	}
	data, err := client.run(ctx, globalArguments(expected.command, "compute", "routes", "list", "--filter=id="+original.IncarnationID, subnetRoutesFormat), "subnet original route")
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
		data, err := client.run(ctx, globalArguments(expected.command, "compute", kind, "list", format), "subnet dependencies")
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
	data, err := client.run(ctx, globalArguments(expected.command, "compute", "instances", "list", "--format=json(id,networkInterfaces[].subnetwork)"), "subnet workload dependencies")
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
