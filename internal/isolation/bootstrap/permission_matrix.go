// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"fmt"
	"sort"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

const projectPermissionResourceID = "project"

const (
	permissionServiceCompute   = "compute.googleapis.com"
	permissionServiceIAM       = "iam.googleapis.com"
	permissionServiceProject   = "cloudresourcemanager.googleapis.com"
	permissionServiceRun       = "run.googleapis.com"
	permissionServiceScheduler = "cloudscheduler.googleapis.com"
	permissionServiceStorage   = "storage.googleapis.com"
)

// bindStepPermissionMatrices derives the only allowed forward and
// compensation matrices from the closed step registry and desired resources.
// Callers never supply resource scopes.
func bindStepPermissionMatrices(
	definitions []stepDefinition,
	resources []DesiredResource,
	principal string,
) ([]stepDefinition, error) {
	bound := append([]stepDefinition(nil), definitions...)
	byID := make(map[string]DesiredResource, len(resources))
	for _, resource := range resources {
		if resource.ID == "" {
			return nil, invalidCompile("permission resource")
		}
		byID[resource.ID] = resource
	}
	for index := range bound {
		forward, err := buildPermissionMatrix(bound[index], byID, principal, false)
		if err != nil {
			return nil, err
		}
		compensation, err := buildPermissionMatrix(bound[index], byID, principal, true)
		if err != nil {
			return nil, err
		}
		bound[index].forwardPermissions = forward
		bound[index].compensationPermissions = compensation
	}
	return bound, nil
}

func buildPermissionMatrix(
	definition stepDefinition,
	resources map[string]DesiredResource,
	principal string,
	compensation bool,
) ([]PermissionRequirement, error) {
	permissions := definition.permissions
	if compensation {
		permissions = compensationPermissionNames(definition.kind)
	}
	result := make([]PermissionRequirement, 0)
	for _, permission := range permissions {
		resourceIDs, ok := permissionTargetIDs(definition.id, permission, compensation)
		if definition.storageObjectPolicyLookup && !compensation && definition.id == "k2h-lock-adoption" && permission == "storage.objects.create" {
			resourceIDs = []string{"environment-lock", "pending-harness", "control-adoption"}
		}
		if definition.storageObjectPolicyLookup && !compensation && definition.id == "k2h-lock-adoption" && permission == "storage.objects.delete" {
			resourceIDs = []string{"environment-lock", "pending-harness"}
		}

		if !ok || len(resourceIDs) == 0 {
			return nil, invalidCompile("permission target " + definition.id)
		}
		for _, resourceID := range resourceIDs {
			requirement, err := permissionRequirement(
				definition.id, definition.identity, principal, permission, resourceID, resources,
			)
			if err != nil {
				return nil, invalidCompile("permission scope " + definition.id)
			}
			if definition.storageObjectPolicyLookup && requirement.ResourceType == permissionServiceStorage+"/Object" {
				object := resources[resourceID]
				parent, ok := resourcesByProviderID(resources, object.ParentProviderID)
				if !ok || parent.Kind != ResourceBucket || parent.Project != object.Project {
					return nil, invalidCompile("object permission policy parent")
				}
				// Policy Troubleshooter resolves IAM on the bucket. The condition
				// context remains the exact object; it is never replaced by the parent.
				requirement.FullResourceName = "//" + permissionServiceStorage + "/projects/_/buckets/" + parent.Name
			}
			result = append(result, requirement)
		}
	}
	sortPermissionRequirements(result)
	for index := 1; index < len(result); index++ {
		if permissionRequirementKey(result[index-1]) == permissionRequirementKey(result[index]) {
			return nil, invalidCompile("duplicate permission requirement")
		}
	}
	return result, nil
}

func permissionTargetIDs(stepID, permission string, compensation bool) ([]string, bool) {
	// Inventory and operation polling authorize on the project for both
	// forward execution and compensation, not on a future resource.
	if strings.HasPrefix(permission, "compute.") &&
		(strings.HasSuffix(permission, ".list") || permission == "compute.globalOperations.get" || permission == "compute.regionOperations.get") {
		return []string{projectPermissionResourceID}, true
	}
	if !compensation && permission == "storage.buckets.list" {
		return []string{projectPermissionResourceID}, true
	}
	if compensation {
		switch stepID {
		case "k1a-audit-handoff":
			if strings.HasPrefix(permission, "storage.objects.") {
				return []string{"audit-bucket"}, true
			}
			return []string{"audit-bucket"}, true
		case "k2c-control-create", "k2-control-bucket":
			return []string{"control-bucket"}, true
		case "k3-bucket-iam":
			return []string{"audit-bucket", "control-bucket"}, true
		case "t1-network":
			return []string{"test-network"}, true
		case "t2-subnet":
			return []string{"test-subnet"}, true
		case "t3-nat":
			return []string{"test-router"}, true
		case "t4-firewall":
			return []string{"test-iap-firewall", "test-internal-firewall"}, true
		case "t5-identities":
			switch {
			case strings.HasPrefix(permission, "iam.roles."):
				return identityRoleResourceIDs(), true
			case permission == "iam.serviceAccounts.setIamPolicy":
				return identityPolicyServiceAccountResourceIDs(), true
			case strings.HasPrefix(permission, "iam.serviceAccounts."):
				return identityServiceAccountResourceIDs(), true
			case strings.HasPrefix(permission, "resourcemanager.projects."):
				return []string{projectPermissionResourceID}, true
			}
		case "t6-control-prefix":
			return []string{"control-bucket"}, true
		case "t7-nightly-wipe":
			if strings.HasPrefix(permission, "cloudscheduler.jobs.") {
				return []string{"test-wipe-scheduler"}, true
			}
			if strings.HasPrefix(permission, "run.jobs.") {
				return []string{"test-wipe-job"}, true
			}
		}
		return nil, false
	}

	switch stepID {
	case "k1a-audit-handoff":
		if permission == "storage.buckets.create" {
			return []string{projectPermissionResourceID}, true
		}
		return []string{"audit-bucket"}, true
	case "bootstrap-owner-election":
		return []string{"audit-bucket"}, true
	case "k2c-control-create", "k2-control-bucket":
		if permission == "storage.buckets.create" || permission == "storage.buckets.list" {
			return []string{projectPermissionResourceID}, true
		}
		return []string{"control-bucket"}, true
	case "k2l-bootstrap-lock":
		return []string{"environment-lock"}, true
	case "k2h-lock-adoption":
		switch permission {
		case "storage.objects.create":
			return []string{"pending-harness", "control-adoption"}, true
		case "storage.objects.get":
			return []string{"environment-lock", "pending-harness", "control-adoption"}, true
		case "storage.objects.update", "storage.objects.delete":
			return []string{"environment-lock"}, true
		}
	case "k1b-audit-retention-lock":
		if strings.HasPrefix(permission, "storage.buckets.") {
			return []string{"audit-bucket"}, true
		}
		return []string{"environment-lock"}, true
	case "k3-bucket-iam":
		if strings.HasPrefix(permission, "storage.buckets.") {
			return []string{"audit-bucket", "control-bucket"}, true
		}
		return []string{"environment-lock"}, true
	case "k4-seed-control":
		return []string{"control-adoption", "control-approved-policy", "control-cost-ceiling"}, true
	case "k5-lock-continuity", "terminal-lock-release":
		return []string{"environment-lock"}, true
	case "t1-network":
		// networks.insert authorizes creation on the containing project;
		// the future network cannot be the IAM target of its own creation.
		if permission == "compute.networks.create" {
			return []string{projectPermissionResourceID}, true
		}
		return []string{"test-network"}, true
	case "t2-subnet":
		if permission == "compute.subnetworks.create" {
			return []string{projectPermissionResourceID}, true
		}
		if permission == "compute.networks.updatePolicy" {
			return []string{"test-network"}, true
		}
		return []string{"test-subnet"}, true
	case "t3-nat":
		if permission == "compute.routers.create" {
			return []string{projectPermissionResourceID}, true
		}
		if permission == "compute.networks.updatePolicy" {
			return []string{"test-network"}, true
		}
		return []string{"test-router"}, true
	case "t4-firewall":
		if permission == "compute.firewalls.create" {
			return []string{projectPermissionResourceID}, true
		}
		if permission == "compute.networks.updatePolicy" {
			return []string{"test-network"}, true
		}
		return []string{"test-iap-firewall", "test-internal-firewall"}, true
	case "t5-identities":
		switch {
		case permission == "compute.subnetworks.getIamPolicy" || permission == "compute.subnetworks.setIamPolicy":
			return []string{"test-subnet"}, true
		case permission == "iam.roles.create" || permission == "iam.serviceAccounts.create" ||
			strings.HasPrefix(permission, "resourcemanager.projects."):
			return []string{projectPermissionResourceID}, true
		case strings.HasPrefix(permission, "iam.roles."):
			return identityRoleResourceIDs(), true
		case permission == "iam.serviceAccounts.setIamPolicy":
			return identityPolicyServiceAccountResourceIDs(), true
		case strings.HasPrefix(permission, "iam.serviceAccounts."):
			return identityServiceAccountResourceIDs(), true
		}
	case "t6-control-prefix":
		return []string{"control-bucket"}, true
	case "t7-nightly-wipe":
		switch {
		case permission == "cloudscheduler.jobs.create" || permission == "run.jobs.create":
			return []string{projectPermissionResourceID}, true
		case strings.HasPrefix(permission, "cloudscheduler.jobs."):
			return []string{"test-wipe-scheduler"}, true
		case strings.HasPrefix(permission, "run.jobs."):
			return []string{"test-wipe-job"}, true
		case permission == "iam.serviceAccounts.actAs":
			return []string{"test-wipe-sa"}, true
		case strings.HasPrefix(permission, "storage.objects."):
			return []string{"control-bucket"}, true
		}
	case "t8-isolation-gate":
		switch {
		case strings.HasPrefix(permission, "cloudscheduler.jobs."):
			return []string{"test-wipe-scheduler"}, true
		case strings.HasPrefix(permission, "compute.firewalls."):
			return []string{"test-iap-firewall", "test-internal-firewall"}, true
		case strings.HasPrefix(permission, "compute.networks."):
			return []string{"test-network"}, true
		case strings.HasPrefix(permission, "compute.routers."):
			return []string{"test-router"}, true
		case strings.HasPrefix(permission, "compute.subnetworks."):
			return []string{"test-subnet"}, true
		case strings.HasPrefix(permission, "iam.roles."):
			return identityRoleResourceIDs(), true
		case strings.HasPrefix(permission, "iam.serviceAccounts."):
			return identityServiceAccountResourceIDs(), true
		case strings.HasPrefix(permission, "resourcemanager.projects."):
			return []string{projectPermissionResourceID}, true
		case strings.HasPrefix(permission, "run.jobs."):
			return []string{"test-wipe-job"}, true
		case strings.HasPrefix(permission, "storage.buckets."):
			return []string{"audit-bucket", "control-bucket"}, true
		}
	}
	return nil, false
}

func identityRoleResourceIDs() []string {
	return []string{
		"test-operator-role", "test-destructive-role", "test-operator-support-role",
		"test-destructive-support-role", "test-subnet-user-role",
	}
}

func identityServiceAccountResourceIDs() []string {
	return []string{"test-operator-sa", "test-destructive-sa", "test-vm-sa", "test-wipe-sa"}
}

func identityPolicyServiceAccountResourceIDs() []string {
	return []string{"test-operator-sa", "test-destructive-sa", "test-vm-sa"}
}

func compensationPermissionNames(kind IntentKind) []string {
	switch kind {
	case IntentAuditBootstrap:
		return []string{"storage.buckets.delete", "storage.buckets.get", "storage.objects.delete", "storage.objects.get", "storage.objects.list"}
	case IntentControlBucket:
		return []string{"storage.buckets.delete", "storage.buckets.get", "storage.objects.list"}
	case IntentBucketIAM, IntentControlPrefix:
		return []string{"storage.buckets.getIamPolicy", "storage.buckets.setIamPolicy"}
	case IntentNetwork:
		return []string{
			"compute.networks.delete", "compute.networks.list", "compute.routes.list",
			"compute.subnetworks.list", "compute.routers.list", "compute.firewalls.list",
			"compute.globalOperations.list", "compute.globalOperations.get",
		}
	case IntentSubnet:
		return []string{
			"compute.subnetworks.delete", "compute.subnetworks.list", "compute.routes.list",
			"compute.instances.list", "compute.addresses.list", "compute.forwardingRules.list", "compute.routers.list",
			"compute.regionOperations.list", "compute.regionOperations.get",
		}
	case IntentNAT:
		return []string{"compute.routers.delete", "compute.routers.get", "compute.routers.list", "compute.routers.update"}
	case IntentFirewall:
		return []string{
			"compute.firewalls.delete", "compute.firewalls.list", "compute.instances.list",
			"compute.globalOperations.list", "compute.globalOperations.get",
		}
	case IntentIdentities:
		return []string{
			"iam.roles.delete", "iam.roles.get", "iam.roles.update", "iam.serviceAccounts.delete",
			"iam.serviceAccounts.get", "iam.serviceAccounts.setIamPolicy",
			"resourcemanager.projects.getIamPolicy", "resourcemanager.projects.setIamPolicy",
		}
	case IntentNightlyWipe:
		return []string{"cloudscheduler.jobs.delete", "cloudscheduler.jobs.get", "run.jobs.delete", "run.jobs.get"}
	default:
		return []string{}
	}
}

func permissionRequirement(
	stepID string,
	identity domain.ExecutionIdentity,
	principal, permission, resourceID string,
	resources map[string]DesiredResource,
) (PermissionRequirement, error) {
	resourceName, resourceType, resourceService, err := permissionResourceContext(resourceID, resources)
	if err != nil {
		return PermissionRequirement{}, err
	}
	return PermissionRequirement{
		StepID: stepID, Identity: identity, Principal: principal, Permission: permission,
		ResourceID: resourceID, FullResourceName: "//" + resourceService + "/" + resourceName,
		ResourceName: resourceName, ResourceType: resourceType, ResourceService: resourceService,
	}, nil
}

func permissionResourceContext(resourceID string, resources map[string]DesiredResource) (string, string, string, error) {
	if resourceID == projectPermissionResourceID {
		for _, resource := range resources {
			return "projects/" + resource.Project, permissionServiceProject + "/Project", permissionServiceProject, nil
		}
		return "", "", "", fmt.Errorf("project resource unavailable")
	}
	resource, ok := resources[resourceID]
	if !ok {
		return "", "", "", fmt.Errorf("unknown resource %q", resourceID)
	}
	switch resource.Kind {
	case ResourceBucket:
		return "projects/_/buckets/" + resource.Name, permissionServiceStorage + "/Bucket", permissionServiceStorage, nil
	case ResourceControlObject:
		parent, ok := resourcesByProviderID(resources, resource.ParentProviderID)
		if !ok || parent.Kind != ResourceBucket {
			return "", "", "", fmt.Errorf("object parent")
		}
		return "projects/_/buckets/" + parent.Name + "/objects/" + resource.Name,
			permissionServiceStorage + "/Object", permissionServiceStorage, nil
	case ResourceNetwork:
		return resource.ProviderID, permissionServiceCompute + "/Network", permissionServiceCompute, nil
	case ResourceSubnetwork:
		return resource.ProviderID, permissionServiceCompute + "/Subnetwork", permissionServiceCompute, nil
	case ResourceRouter, ResourceNAT:
		return resource.ProviderID, permissionServiceCompute + "/Router", permissionServiceCompute, nil
	case ResourceFirewall:
		return resource.ProviderID, permissionServiceCompute + "/Firewall", permissionServiceCompute, nil
	case ResourceServiceAccount:
		return resource.ProviderID, permissionServiceIAM + "/ServiceAccount", permissionServiceIAM, nil
	case ResourceCustomRole:
		return resource.ProviderID, permissionServiceIAM + "/Role", permissionServiceIAM, nil
	case ResourceRunJob:
		return "projects/" + resource.Project + "/locations/" + resource.Location + "/jobs/" + resource.Name,
			permissionServiceRun + "/Job", permissionServiceRun, nil
	case ResourceSchedulerJob:
		return "projects/" + resource.Project + "/locations/" + resource.Location + "/jobs/" + resource.Name,
			permissionServiceScheduler + "/Job", permissionServiceScheduler, nil
	default:
		return "", "", "", fmt.Errorf("unsupported resource kind %q", resource.Kind)
	}
}

func resourcesByProviderID(resources map[string]DesiredResource, providerID string) (DesiredResource, bool) {
	var result DesiredResource
	matches := 0
	for _, resource := range resources {
		if resource.ProviderID == providerID {
			result = resource
			matches++
		}
	}
	return result, matches == 1
}

func sortPermissionRequirements(requirements []PermissionRequirement) {
	sort.SliceStable(requirements, func(i, j int) bool {
		return permissionRequirementKey(requirements[i]) < permissionRequirementKey(requirements[j])
	})
}

func permissionRequirementKey(requirement PermissionRequirement) string {
	return strings.Join([]string{
		requirement.StepID, string(requirement.Identity), requirement.Principal, requirement.Permission,
		requirement.ResourceID, requirement.FullResourceName, requirement.ResourceName,
		requirement.ResourceType, requirement.ResourceService,
	}, "\x00")
}
