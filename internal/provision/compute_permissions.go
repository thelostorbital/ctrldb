// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"github.com/thelostorbital/ctrldb/internal/config"
	"strings"
)

// PermissionTarget identifies the resource whose effective permission must be
// freshly proved. It is review data, not a grant or deletion/creation custody.
// The provider adapter must resolve original numeric identities where required;
// project decisions never substitute for existing-child checks. Creation of an
// absent child needs a separate inheritance proof with its exact condition
// context and no direct child policy or Resource Manager tag inputs.
type PermissionTarget struct {
	Permission string `json:"permission"`
	ResourceID string `json:"resourceId"`
	Project    string `json:"project"`
	Location   string `json:"location"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
}

func projectComputePermission(c config.ProvisioningConfiguration, permission string) PermissionTarget {
	return PermissionTarget{permission, "project", c.Project(), "global", c.Project(), "project"}
}

// Required by the exact disks.insert profile: separate blank data disk and
// image-backed boot disk, labels, no snapshot/KMS/storage-pool inputs.
// https://docs.cloud.google.com/compute/docs/reference/rest/v1/disks/insert
func diskCreationPermissions(c config.ProvisioningConfiguration, id string, image *DiskImageExpectation) []PermissionTarget {
	name := c.DataDisk()
	if id == "boot-disk" {
		name = c.Instance() + "-boot"
	} else if id != "data-disk" || image != nil {
		return nil
	}
	if id == "boot-disk" && image == nil {
		return nil
	}
	result := []PermissionTarget{projectComputePermission(c, "compute.disks.create"), {"compute.disks.setLabels", id, c.Project(), c.Zone(), name, "disk"}}
	if id == "boot-disk" && image != nil {
		// Source is already constructed from the verified immutable image review.
		parts := strings.Split(image.Source, "/")
		if len(parts) != 5 || parts[0] != "projects" || parts[2] != "global" || parts[3] != "images" || parts[1] == "" || parts[4] == "" {
			return nil
		}
		result = append(result, PermissionTarget{"compute.images.useReadOnly", "boot-image", parts[1], "global", parts[4], "image"})
	}
	return result
}

// Required by the existing private instances.insert body with separately
// created READ_WRITE disks, explicit subnet/address, tags/labels/metadata and
// one attached user-managed identity. No external IP or legacy network grants.
// https://docs.cloud.google.com/compute/docs/instances/create-start-instance
// https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/insert
// https://docs.cloud.google.com/compute/docs/instance-groups/configuring-stateful-ip-addresses-in-migs
func instanceCreationPermissions(c config.ProvisioningConfiguration) []PermissionTarget {
	result := []PermissionTarget{}
	for _, permission := range []string{"compute.instances.create"} {
		result = append(result, projectComputePermission(c, permission))
	}
	for _, permission := range []string{"compute.instances.setMetadata", "compute.instances.setTags", "compute.instances.setLabels", "compute.instances.setServiceAccount", "compute.instances.setDeletionProtection"} {
		result = append(result, PermissionTarget{permission, "instance", c.Project(), c.Zone(), c.Instance(), "instance"})
	}
	for _, disk := range [][2]string{{"boot-disk", c.Instance() + "-boot"}, {"data-disk", c.DataDisk()}} {
		result = append(result, PermissionTarget{"compute.disks.use", disk[0], c.Project(), c.Zone(), disk[1], "disk"})
	}
	result = append(result, PermissionTarget{"compute.addresses.useInternal", "address", c.Project(), c.Region(), c.AddressName(), "address"})
	result = append(result, PermissionTarget{"compute.subnetworks.use", "subnet", c.Project(), c.Region(), c.Subnet(), "subnetwork"})
	result = append(result, PermissionTarget{"iam.serviceAccounts.actAs", "host-identity", c.Project(), "global", c.HostServiceAccount(), "serviceAccount"})
	return result
}

// HostResourceReadRequirements describes only the native host's resource-identity
// and environment-lock reads. It is not the complete host IAM policy or proof of effective access.
// The attached identity, rather than the operator, must have these permissions.
type HostResourceReadRequirements struct {
	Principal string             `json:"principal"`
	Targets   []PermissionTarget `json:"targets"`
}

// The boot observer calls instances.get and disks.get with these exact targets:
// https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/get
// https://docs.cloud.google.com/compute/docs/reference/rest/v1/disks/get
// Names identify review targets only; runtime must still match original IDs.
func hostResourceReads(c config.ProvisioningConfiguration) HostResourceReadRequirements {
	return HostResourceReadRequirements{
		Principal: "serviceAccount:" + c.HostServiceAccount(),
		Targets: []PermissionTarget{
			{"compute.instances.get", "instance", c.Project(), c.Zone(), c.Instance(), "instance"},
			{"compute.disks.get", "boot-disk", c.Project(), c.Zone(), c.Instance() + "-boot", "disk"},
			{"compute.disks.get", "data-disk", c.Project(), c.Zone(), c.DataDisk(), "disk"},
			{"storage.buckets.get", "control", c.Project(), "global", c.ControlBucket(), "bucket"},
			{"storage.objects.get", "environment-lock", c.Project(), "global", c.ControlBucket() + "/locks/" + c.Environment() + ".json", "object"},
		},
	}
}
