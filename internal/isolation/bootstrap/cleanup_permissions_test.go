// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"strings"
	"testing"
)

func TestCleanupPermissionsCoverDependencyInventoryAndOperationEvidence(t *testing.T) {
	// These are the actual provider reads used by the network cleanup adapters,
	// including the SDK's synchronous operation polling after delete dispatch.
	required := map[string][]string{
		"t1-network":  {"compute.networks.list", "compute.routes.list", "compute.subnetworks.list", "compute.routers.list", "compute.firewalls.list", "compute.globalOperations.list", "compute.globalOperations.get"},
		"t2-subnet":   {"compute.subnetworks.list", "compute.routes.list", "compute.instances.list", "compute.addresses.list", "compute.forwardingRules.list", "compute.routers.list", "compute.regionOperations.list", "compute.regionOperations.get"},
		"t4-firewall": {"compute.firewalls.list", "compute.instances.list", "compute.globalOperations.list", "compute.globalOperations.get"},
	}
	compiled := mustCompile(t, validCompileRequest(t))
	for _, intent := range compiled.Intents() {
		reads, ok := required[intent.StepID]
		if !ok {
			continue
		}
		for _, name := range reads {
			found := false
			for _, permission := range intent.CompensationPermissions {
				if permission.Permission != name {
					continue
				}
				found = true
				if permission.ResourceID != "project" || permission.ResourceName != "projects/"+testProject || permission.ResourceType != "cloudresourcemanager.googleapis.com/Project" {
					t.Fatalf("%s %s does not cover project inventory/polling", intent.StepID, name)
				}
			}
			if !found {
				t.Fatalf("%s omits cleanup prerequisite %s", intent.StepID, name)
			}
		}
		for _, permission := range intent.CompensationPermissions {
			if strings.HasSuffix(permission.Permission, ".delete") && permission.ResourceID == "project" {
				t.Fatal("cleanup broadened deletion scope")
			}
		}
	}
}
