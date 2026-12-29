// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import "strconv"

const (
	iamCatalogVersion         = "ctrldb.ctrlboard.dev/iam-catalog/d159-v2"
	iamRoleStageGA            = "GA"
	iamTokenCreatorRole       = "roles/iam.serviceAccountTokenCreator"
	iamServiceAccountUserRole = "roles/iam.serviceAccountUser"
)

var iamOperatorPermissions = []string{
	"compute.disks.create", "compute.disks.get", "compute.disks.use",
	"compute.firewalls.create", "compute.firewalls.get", "compute.instances.create",
	"compute.instances.get", "compute.instances.reset", "compute.instances.setMetadata",
	"compute.instances.setServiceAccount",
}

var iamOperatorSupportPermissions = []string{
	"compute.disks.list", "compute.firewalls.list", "compute.globalOperations.get",
	"compute.instances.list", "compute.networks.get", "compute.networks.updatePolicy",
	"compute.regionOperations.get", "compute.subnetworks.get", "compute.zoneOperations.get",
}

var iamDestructivePermissions = []string{
	"compute.disks.delete", "compute.disks.get", "compute.firewalls.delete",
	"compute.firewalls.get", "compute.instances.delete", "compute.instances.get",
}

var iamDestructiveSupportPermissions = []string{
	"compute.addresses.list", "compute.disks.list", "compute.firewalls.list", "compute.globalOperations.get",
	"compute.instances.list", "compute.networks.updatePolicy", "compute.regionOperations.get",
	"compute.resourcePolicies.list", "compute.snapshots.list", "compute.zoneOperations.get",
}

func iamIdentitiesDesiredState(desired HarnessDesiredState) IAMIdentitiesDesiredState {
	principal := func(role, email string) IAMPrincipalDesiredState {
		return IAMPrincipalDesiredState{Role: role, Member: "serviceAccount:" + email, Email: email}
	}
	principals := IAMPrincipalSetDesiredState{
		Project:         desired.Project,
		Human:           IAMPrincipalDesiredState{Role: "human", Member: "user:" + desired.Account, Email: desired.Account},
		CI:              IAMPrincipalDesiredState{Role: "ci", Member: desired.CIPrincipal},
		TestOperator:    principal("test-operator", desired.OperatorPrincipal),
		TestDestructive: principal("test-destructive", desired.DestructivePrincipal),
		TestVM:          principal("test-vm", desired.VMPrincipal),
		TestWipe:        principal("test-wipe", desired.WipePrincipal),
	}
	roles := []IAMRoleDesiredState{
		iamRole(desired.OperatorRole, "CtrlDB test operator", "CtrlDB WF-TEST-01 run-scoped Compute instance, disk, and classic firewall mutation", iamOperatorPermissions),
		iamRole(desired.DestructiveRole, "CtrlDB test destructive", "CtrlDB WF-TEST-01 run-scoped Compute instance, disk, and classic firewall deletion", iamDestructivePermissions),
		iamRole(desired.OperatorSupportRole, "CtrlDB test operator support", "CtrlDB WF-TEST-01 minimum project-scoped operator support", iamOperatorSupportPermissions),
		iamRole(desired.DestructiveSupportRole, "CtrlDB test destructive support", "CtrlDB WF-TEST-01 minimum project-scoped destructive support", iamDestructiveSupportPermissions),
		iamRole(desired.SubnetUserRole, "CtrlDB test subnet user", "CtrlDB WF-TEST-01 exact-subnetwork use", []string{"compute.subnetworks.use"}),
	}
	return IAMIdentitiesDesiredState{
		CatalogVersion: iamCatalogVersion, Principals: principals, Roles: roles,
		ProjectBindings: iamProjectBindings(desired, principals),
		SubnetBindings: []IAMBindingDesiredState{{
			Target: "subnetwork", Project: desired.Project, Resource: desired.Subnet, Location: desired.Region,
			Role: iamCustomRoleName(desired.Project, desired.SubnetUserRole), Member: principals.TestOperator.Member,
		}},
		ServiceAccountBindings: []IAMBindingDesiredState{
			iamServiceAccountBinding(desired.Project, principals.TestOperator.Email, iamTokenCreatorRole, principals.Human.Member),
			iamServiceAccountBinding(desired.Project, principals.TestOperator.Email, iamTokenCreatorRole, principals.CI.Member),
			iamServiceAccountBinding(desired.Project, principals.TestDestructive.Email, iamTokenCreatorRole, principals.Human.Member),
			iamServiceAccountBinding(desired.Project, principals.TestDestructive.Email, iamTokenCreatorRole, principals.CI.Member),
			iamServiceAccountBinding(desired.Project, principals.TestVM.Email, iamServiceAccountUserRole, principals.TestOperator.Member),
		},
	}
}

func iamRole(id, title, description string, permissions []string) IAMRoleDesiredState {
	return IAMRoleDesiredState{
		ID: id, Title: title, Description: description + " (" + iamCatalogVersion + ")",
		Stage: iamRoleStageGA, Permissions: append([]string(nil), permissions...),
	}
}

func iamCustomRoleName(project, id string) string { return "projects/" + project + "/roles/" + id }

func iamComputeName(project, scope, collection, name string) string {
	return "projects/" + project + "/" + scope + "/" + collection + "/" + name
}

func iamProjectBindings(desired HarnessDesiredState, principals IAMPrincipalSetDesiredState) []IAMBindingDesiredState {
	type grant struct {
		principal IAMPrincipalDesiredState
		role      string
	}
	grants := []grant{
		{principals.TestOperator, desired.OperatorRole},
		{principals.TestDestructive, desired.DestructiveRole},
		{principals.TestWipe, desired.DestructiveRole},
	}
	firewall := func(name string) string { return iamComputeName(desired.Project, "global", "firewalls", name) }
	// Resource names enter the CEL conditions only as quoted string literals.
	quote := strconv.Quote
	clauses := []struct{ title, expression string }{
		{"instances", `resource.type == "compute.googleapis.com/Instance" && resource.name.startsWith(` + quote(iamComputeName(desired.Project, "zones/"+desired.Zone, "instances", desired.NamePrefix)) + `)`},
		{"disks", `resource.type == "compute.googleapis.com/Disk" && (resource.name.startsWith(` + quote(iamComputeName(desired.Project, "zones/"+desired.Zone, "disks", desired.NamePrefix)) + `) || resource.name.startsWith(` + quote(iamComputeName(desired.Project, "regions/"+desired.Region, "disks", desired.NamePrefix)) + `))`},
		{"firewalls", `resource.type == "compute.googleapis.com/Firewall" && resource.name.startsWith(` + quote(firewall(desired.NamePrefix)) + `) && resource.name != ` + quote(firewall(desired.IAPFirewall)) + ` && resource.name != ` + quote(firewall(desired.InternalFirewall))},
	}
	result := make([]IAMBindingDesiredState, 0, 12)
	for _, grant := range grants {
		for _, clause := range clauses {
			result = append(result, IAMBindingDesiredState{
				Target: "project", Project: desired.Project, Resource: desired.Project,
				Role: iamCustomRoleName(desired.Project, grant.role), Member: grant.principal.Member,
				Condition: &IAMConditionDesiredState{
					Title:       grant.principal.Role + "/" + clause.title,
					Description: "CtrlDB " + iamCatalogVersion, Expression: clause.expression,
				},
			})
		}
	}
	for _, grant := range []grant{
		{principals.TestOperator, desired.OperatorSupportRole},
		{principals.TestDestructive, desired.DestructiveSupportRole},
		{principals.TestWipe, desired.DestructiveSupportRole},
	} {
		result = append(result, IAMBindingDesiredState{
			Target: "project", Project: desired.Project, Resource: desired.Project,
			Role: iamCustomRoleName(desired.Project, grant.role), Member: grant.principal.Member,
		})
	}
	return result
}

func iamServiceAccountBinding(project, account, role, member string) IAMBindingDesiredState {
	return IAMBindingDesiredState{
		Target: "service-account", Project: project, Resource: account, Role: role, Member: member,
	}
}
