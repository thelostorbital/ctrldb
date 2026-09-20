// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
)

// requireNoFirewallWorkloads reads every project instance without a provider
// filter or limit. Cleanup waits until the firewall's network has no VM NICs,
// including stopped VMs; it never infers safety from test tags or VM names.
func (client *NetworkClient) requireNoFirewallWorkloads(ctx context.Context, expected expectedNetworkResource) error {
	data, err := client.run(ctx, globalArguments(expected.command, "compute", "instances", "list", "--format=json(id,networkInterfaces[].network)"), "firewall workload dependencies")
	if err != nil {
		return err
	}
	var instances []struct {
		ID         string `json:"id"`
		Interfaces []struct {
			Network string `json:"network"`
		} `json:"networkInterfaces"`
	}
	if decodeNetworkProviderJSON(data, &instances) != nil || instances == nil {
		return networkError(NetworkFailureSchema, "firewall workload inventory")
	}
	network := networkProvider(expected.command.project, "global", "networks", expected.firewall.network)
	seen := make(map[string]bool, len(instances))
	for _, instance := range instances {
		if !validNetworkID(instance.ID) || seen[instance.ID] || len(instance.Interfaces) == 0 {
			return networkError(NetworkFailureSchema, "firewall workload identity")
		}
		seen[instance.ID] = true
		for _, nic := range instance.Interfaces {
			if !validFirewallWorkloadNetwork(nic.Network) {
				return networkError(NetworkFailureSchema, "firewall workload network")
			}
			if computeSelfLinkMatches(nic.Network, network) {
				return expected.drift("firewall network still has workloads")
			}
		}
	}
	return nil
}

func validFirewallWorkloadNetwork(link string) bool {
	path := strings.TrimPrefix(strings.TrimPrefix(link, "https://www.googleapis.com/compute/v1/"), "https://compute.googleapis.com/compute/v1/")
	parts := strings.Split(path, "/")
	return len(parts) == 5 && parts[0] == "projects" && networkNamePattern.MatchString(parts[1]) && parts[2] == "global" && parts[3] == "networks" && networkNamePattern.MatchString(parts[4]) && computeSelfLinkMatches(link, path)
}
