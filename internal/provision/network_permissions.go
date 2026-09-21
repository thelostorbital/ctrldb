// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/config"
)

// NetworkPermissionRequirement is an insertion prerequisite for a saved
// request, not evidence that the caller holds the permission. Referenced
// network/subnet identities must exist and be revalidated before dispatch.
// Absent resource creation permissions need a creation-specific inherited
// policy proof with the correct provider condition context, never an existing
// resource permission fallback. These rows do not include discovery, operation
// polling, cleanup, identity-attachment or database-user permissions.
type NetworkPermissionRequirement struct {
	ResourceID string             `json:"resourceId"`
	Targets    []PermissionTarget `json:"targets"`
}

// Creation rights and referenced-network updatePolicy are distinct checks.
// Creation targets the future resource; project policy inheritance does
// not change that authorization target into the project. The addresses.insert
// profile is a new INTERNAL GCE_ENDPOINT reservation, not promotion of an
// existing instance's IP, so compute.instances.update is not requested.
// https://docs.cloud.google.com/compute/docs/reference/rest/v1/networks/insert
// https://docs.cloud.google.com/compute/docs/reference/rest/v1/subnetworks/insert
// https://docs.cloud.google.com/compute/docs/reference/rest/v1/routers/insert
// https://docs.cloud.google.com/compute/docs/reference/rest/v1/firewalls/insert
// https://docs.cloud.google.com/vpc/docs/reserve-static-internal-ip-address
func networkPermissionRequirements(c config.ProvisioningConfiguration, requests []NetworkCreationRequest, application *NetworkCreationRequest) ([]NetworkPermissionRequirement, error) {
	all := append([]NetworkCreationRequest(nil), requests...)
	if application != nil {
		all = append(all, *application)
	}
	result := make([]NetworkPermissionRequirement, 0, len(all))
	network := PermissionTarget{"compute.networks.updatePolicy", "network", c.Project(), "global", c.Network(), "network"}
	for _, request := range all {
		var body struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(request.Body, &body) != nil || body.Name == "" {
			return nil, rejected("network creation permission target missing")
		}
		location := request.Region
		if location == "" {
			location = "global"
		}
		create := func(permission, kind string) PermissionTarget {
			return PermissionTarget{permission, request.ResourceID, c.Project(), location, body.Name, kind}
		}
		var targets []PermissionTarget
		switch request.ResourceID {
		case "network":
			targets = []PermissionTarget{create("compute.networks.create", "network")}
		case "subnet", "restore-subnet":
			targets = []PermissionTarget{create("compute.subnetworks.create", "subnetwork"), network}
		case "router":
			targets = []PermissionTarget{create("compute.routers.create", "router"), network}
		case "admin-firewall", "application-firewall":
			targets = []PermissionTarget{create("compute.firewalls.create", "firewall"), network}
		case "address":
			targets = []PermissionTarget{
				{"compute.addresses.create", "address", c.Project(), c.Region(), c.AddressName(), "address"},
				{"compute.addresses.createInternal", "address", c.Project(), c.Region(), c.AddressName(), "address"},
				{"compute.subnetworks.use", "subnet", c.Project(), c.Region(), c.Subnet(), "subnetwork"},
			}
		default:
			return nil, rejected("unmapped network creation permissions")
		}
		result = append(result, NetworkPermissionRequirement{request.ResourceID, targets})
	}
	return result, nil
}
