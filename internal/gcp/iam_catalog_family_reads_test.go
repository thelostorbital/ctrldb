// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"slices"
	"testing"
)

// D-159 withholds create and delete for snapshots, addresses and resource
// policies. The wipe's three read-only listings are the only admitted
// members of those families, and only the destructive support role holds them.
func TestIAMExcludedFamiliesAdmitOnlyTheWipeListings(t *testing.T) {
	for _, permission := range []string{"compute.addresses.list", "compute.resourcePolicies.list", "compute.snapshots.list"} {
		if IAMPermissionExcluded(permission) || !IAMTestPermissionAdmitted(permission) {
			t.Fatalf("%s must be admitted", permission)
		}
		if !slices.Contains(IAMTestDestructiveSupportRole().Permissions, permission) {
			t.Fatalf("destructive support role lacks %s", permission)
		}
		for _, role := range []IAMRoleDefinition{IAMTestOperatorRole(), IAMTestOperatorSupportRole(), IAMTestDestructiveRole(), IAMTestSubnetUserRole()} {
			if slices.Contains(role.Permissions, permission) {
				t.Fatalf("%s holds %s", role.ID, permission)
			}
		}
	}
	for _, permission := range []string{"compute.addresses.create", "compute.addresses.delete", "compute.addresses.get", "compute.addresses.use",
		"compute.resourcePolicies.create", "compute.resourcePolicies.delete", "compute.resourcePolicies.get",
		"compute.snapshots.create", "compute.snapshots.delete", "compute.snapshots.get", "compute.snapshots.useReadOnly"} {
		if !IAMPermissionExcluded(permission) || IAMTestPermissionAdmitted(permission) {
			t.Fatalf("%s must stay excluded", permission)
		}
	}
}
