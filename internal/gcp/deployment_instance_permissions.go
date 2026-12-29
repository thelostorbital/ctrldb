// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func (p *approvedPrivateNetwork) instancePermissionProbes(account string, r provision.InstanceCreationRequest) ([]backupAccessProbe, error) {
	var body instanceExpectedBody
	if json.Unmarshal(r.Body, &body) != nil {
		return nil, errInstanceInsert
	}
	root := "projects/" + r.Project
	probes := make([]backupAccessProbe, 0, len(r.CreationPermissions))
	for _, v := range r.CreationPermissions {
		probe := IAMProbe{StepID: "instance", Principal: account, Permission: v.Permission, Expected: IAMDecisionGranted, ResourceService: "compute.googleapis.com"}
		switch v.Kind {
		case "project":
			probe.ResourceService = "cloudresourcemanager.googleapis.com"
			probe.ResourceType = "cloudresourcemanager.googleapis.com/Project"
			probe.ResourceName = root
		case "instance":
			if v.Name != body.Name || v.Location != r.Zone || !instanceInheritedPermission(v.Permission) {
				return nil, errInstanceInsert
			}
			probe.ResourceType = "compute.googleapis.com/Instance"
			probe.ResourceName = root + "/zones/" + r.Zone + "/instances/" + body.Name
			probe.FullResourceName = "//cloudresourcemanager.googleapis.com/" + root
		case "disk":
			disk, ok := p.disks[v.ResourceID]
			if !ok || disk.submission.diskName != v.Name || v.Location != r.Zone {
				return nil, errInstanceInsert
			}
			probe.ResourceType = "compute.googleapis.com/Disk"
			probe.ResourceName = root + "/zones/" + r.Zone + "/disks/" + disk.submission.diskID
		case "address":
			if v.Name != p.addressSubmission.addressName || v.Location != p.addressTarget.Region {
				return nil, errInstanceInsert
			}
			probe.ResourceType = "compute.googleapis.com/Address"
			probe.ResourceName = root + "/regions/" + v.Location + "/addresses/" + p.addressSubmission.addressID
		case "subnetwork":
			if v.Name != p.primary.submission.subnetName || v.Location != p.primary.submission.target.Region {
				return nil, errInstanceInsert
			}
			probe.ResourceType = "compute.googleapis.com/Subnetwork"
			probe.ResourceName = root + "/regions/" + v.Location + "/subnetworks/" + p.primary.submission.subnetID
		case "serviceAccount":
			original := p.identities["host-identity"]
			if v.Name != original.Email || v.Permission != "iam.serviceAccounts.actAs" {
				return nil, errInstanceInsert
			}
			probe.ResourceService = "iam.googleapis.com"
			probe.ResourceType = "iam.googleapis.com/ServiceAccount"
			probe.ResourceName = root + "/serviceAccounts/" + original.UniqueID
		default:
			return nil, errInstanceInsert
		}
		if v.Project != r.Project {
			return nil, errInstanceInsert
		}
		if probe.FullResourceName == "" {
			probe.FullResourceName = "//" + probe.ResourceService + "/" + probe.ResourceName
		}
		probes = append(probes, backupAccessProbe{Probe: probe, Expectation: backupAccessGranted})
	}
	return probes, nil
}

// Only the five child permissions required by the closed, absent-VM insert
// profile may use project inheritance with a future VM condition context.
func instanceInheritedPermission(permission string) bool {
	switch permission {
	case "compute.instances.setMetadata", "compute.instances.setTags", "compute.instances.setLabels", "compute.instances.setServiceAccount", "compute.instances.setDeletionProtection":
		return true
	}
	return false
}
func validFutureInstanceContext(t sdkIAMContextTarget) bool {
	p := t.Probe
	if !instanceInheritedPermission(p.Permission) || p.ResourceService != "compute.googleapis.com" || p.ResourceType != "compute.googleapis.com/Instance" || p.FullResourceName != "//cloudresourcemanager.googleapis.com/projects/"+t.Project {
		return false
	}
	parts := strings.Split(p.ResourceName, "/")
	return len(parts) == 6 && parts[0] == "projects" && parts[1] == t.Project && parts[2] == "zones" && hostDiskZonePattern.MatchString(parts[3]) && parts[4] == "instances" && networkNamePattern.MatchString(parts[5])
}
