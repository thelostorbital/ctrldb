// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"strings"
	"testing"
)

func TestForwardNetworkPermissionsCoverProviderPrerequisites(t *testing.T) {
	// Include exact-name inventory, original creation evidence and the SDK's
	// synchronous polling. Insert authorizes on the project; updatePolicy
	// authorizes on the existing parent VPC, never on the future child.
	required := map[string][]string{
		"t1-network":        {"compute.networks.create", "compute.networks.list", "compute.routes.list", "compute.globalOperations.list", "compute.globalOperations.get"},
		"t2-subnet":         {"compute.subnetworks.create", "compute.subnetworks.list", "compute.routes.list", "compute.regionOperations.list", "compute.regionOperations.get", "compute.networks.updatePolicy"},
		"t3-nat":            {"compute.routers.create", "compute.routers.list", "compute.regionOperations.list", "compute.regionOperations.get", "compute.networks.updatePolicy"},
		"t4-firewall":       {"compute.firewalls.create", "compute.firewalls.list", "compute.globalOperations.list", "compute.globalOperations.get", "compute.networks.updatePolicy"},
		"t8-isolation-gate": {"compute.networks.list", "compute.subnetworks.list", "compute.routers.list", "compute.firewalls.list"},
	}
	request := initialCompileRequest(t)
	plan := mustCompile(t, request)
	for _, intent := range plan.Intents() {
		names, ok := required[intent.StepID]
		if !ok {
			continue
		}
		for _, name := range names {
			t.Run(intent.StepID+"/"+name, func(t *testing.T) {
				proof := PermissionEvidence{Schema: PermissionEvidenceSchemaV2, Account: request.Preflight.Account(), Project: request.Configuration.Project(), ObservedAt: request.CreatedAt, ValidUntil: request.Permissions.ValidUntil}
				index := -1
				for _, r := range intent.ForwardPermissions {
					if r.Permission == name {
						if index != -1 {
							t.Fatal("duplicate prerequisite")
						}
						index = len(proof.Grants)
						target := "project"
						if name == "compute.networks.updatePolicy" {
							target = "test-network"
						}
						if r.ResourceID != target {
							t.Fatalf("%s scoped to %s, want %s", name, r.ResourceID, target)
						}
						if target == "project" && (r.ResourceName != "projects/"+testProject || r.ResourceType != "cloudresourcemanager.googleapis.com/Project") {
							t.Fatal("inventory/create proof is not project-scoped")
						}
					}
					if r.Permission == "compute.routers.update" && r.ResourceID != "test-router" {
						t.Fatal("router update broadened")
					}
					proof.Grants = append(proof.Grants, PermissionGrant{PermissionRequirement: r, Granted: true})
				}
				if index < 0 {
					t.Fatal("missing provider prerequisite")
				}
				refreshPermissionRevision(t, &proof)
				if err := ValidateClaimPermissionEvidence(plan, intent.StepID, &proof, request.CreatedAt); err != nil {
					t.Fatal(err)
				}
				proof.Grants[index].Granted = false
				refreshPermissionRevision(t, &proof)
				if err := ValidateClaimPermissionEvidence(plan, intent.StepID, &proof, request.CreatedAt); err == nil {
					t.Fatal("denied prerequisite authorized claim")
				}
				proof.Grants = append(proof.Grants[:index], proof.Grants[index+1:]...)
				refreshPermissionRevision(t, &proof)
				if err := ValidateClaimPermissionEvidence(plan, intent.StepID, &proof, request.CreatedAt); err == nil {
					t.Fatal("missing prerequisite authorized claim")
				}
			})
		}
		for _, r := range intent.ForwardPermissions {
			if strings.HasSuffix(r.Permission, ".delete") {
				t.Fatal("forward proof acquired cleanup authority")
			}
		}
	}
}
