// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

type ProvisioningReadRequest struct {
	Account       string
	Configuration config.ProvisioningConfiguration
}

// ObserveProvisioning reads complete project inventories for the closed
// provisioning scope through the same pinned SDK boundary as other discovery.
// Any failed source rejects the entire observation; no partial absence proof
// is returned. Readiness, IAM authorization and resource custody are separate.
func (client *ReadClient) ObserveProvisioning(ctx context.Context, request ProvisioningReadRequest) (observation.ProvisioningInventory, error) {
	c := request.Configuration
	if client == nil || client.boundary == nil || client.clock == nil || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(request.Account) || c.Revision() == "" {
		return observation.ProvisioningInventory{}, &ReadError{kind: ReadFailureInvalid, source: "provisioning read context"}
	}
	observedAt := client.clock().UTC()
	if observedAt.IsZero() {
		return observation.ProvisioningInventory{}, &ReadError{kind: ReadFailureInvalid, source: "observation clock"}
	}
	common := commandContext{account: request.Account, project: c.Project(), region: c.Region(), zone: c.Zone()}
	common, version, err := client.readIdentity(ctx, common)
	if err != nil {
		return observation.ProvisioningInventory{}, err
	}
	regions, err := client.readRegions(ctx, common)
	if err != nil {
		return observation.ProvisioningInventory{}, err
	}
	zones, err := client.readZones(ctx, common)
	if err != nil {
		return observation.ProvisioningInventory{}, err
	}
	machines, err := client.readMachineTypes(ctx, common)
	if err != nil {
		return observation.ProvisioningInventory{}, err
	}
	subnets, resources, err := client.readSubnets(ctx, common)
	if err != nil {
		return observation.ProvisioningInventory{}, err
	}
	firewalls, firewallResources, err := client.readFirewalls(ctx, common)
	if err != nil {
		return observation.ProvisioningInventory{}, err
	}
	resources = append(resources, firewallResources...)
	readers := []func(context.Context, commandContext) ([]observation.Resource, error){
		client.readNetworks, client.readRouters, client.readInstances, client.readDisks,
		client.readAddresses, client.readServiceAccounts, client.readRoles, client.readBuckets, client.readSecrets,
	}
	for _, read := range readers {
		items, err := read(ctx, common)
		if err != nil {
			return observation.ProvisioningInventory{}, err
		}
		resources = append(resources, items...)
	}
	apis, err := client.readAPIs(ctx, common, observation.ProvisioningInventoryAPIs())
	if err != nil {
		return observation.ProvisioningInventory{}, err
	}
	inventory, err := observation.NewProvisioningInventory(observation.Seed{
		Account: request.Account, Project: c.Project(), Region: c.Region(), Zone: c.Zone(),
		GcloudVersion: version, CompletenessPolicy: observation.GcloudCompletenessPolicy,
		ObservedAt: observedAt, ValidUntil: observedAt.Add(client.evidenceTTL),
		Schemas: observation.ProvisioningSchemas(), Regions: regions, Zones: zones, MachineTypes: machines,
		SubnetRanges: subnets, Resources: resources, APIs: apis, Firewalls: firewalls, Exhaustive: true,
	}, c.Revision())
	if err != nil {
		return observation.ProvisioningInventory{}, &ReadError{kind: ReadFailureSchema, source: "normalized provisioning inventory"}
	}
	if ctx.Err() != nil || !inventory.FreshAt(client.clock().UTC()) {
		return observation.ProvisioningInventory{}, &ReadError{kind: ReadFailureIdentity, source: "provisioning observation expired"}
	}
	return inventory, nil
}
