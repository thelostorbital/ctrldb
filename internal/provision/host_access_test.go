// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestHostReadAccessReviewRejectsRehashedExpansion(t *testing.T) {
	request, _ := requestFixture(t)
	request.BootImage = diskImageFixture(t, request)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	original := plan.JSON()
	requests, err := plan.HostAccessRequests(request.Now)
	if err != nil || len(requests) != 3 {
		t.Fatal("missing host access", err)
	}
	var role HostReadRoleBody
	var binding HostReadBindingBody
	if json.Unmarshal(requests[1].Body, &role) != nil || json.Unmarshal(requests[2].Body, &binding) != nil || role.RoleID != HostReadRoleID(request.Configuration) || !slices.Equal(role.Role.IncludedPermissions, []string{"compute.disks.get", "compute.instances.get", "storage.buckets.get", "storage.objects.get"}) || len(binding.Members) != 1 || binding.Members[0] != "serviceAccount:"+request.Configuration.HostServiceAccount() {
		t.Fatal("host read scope")
	}
	for _, fault := range []string{"write-permission", "unconditional", "other-principal", "other-resource", "other-control-bucket", "other-environment", "old-compute-only-role", "object-write", "other-bootstrap-object", "bootstrap-pin"} {
		t.Run(fault, func(t *testing.T) {
			var wire planWire
			if json.Unmarshal(original, &wire) != nil {
				t.Fatal("plan")
			}
			switch fault {
			case "write-permission":
				changed := role
				changed.Role.IncludedPermissions = []string{"compute.instances.delete"}
				wire.HostAccessRequests[1].Body, _ = json.Marshal(changed)
			case "unconditional":
				changed := binding
				changed.Condition.Expression = "true"
				wire.HostAccessRequests[2].Body, _ = json.Marshal(changed)
			case "other-principal":
				changed := binding
				changed.Members = []string{"user:other@example.invalid"}
				wire.HostAccessRequests[2].Body, _ = json.Marshal(changed)
			case "old-compute-only-role", "object-write":
				changed := role
				changed.Role.IncludedPermissions = append([]string(nil), role.Role.IncludedPermissions...)
				if fault == "object-write" {
					changed.Role.IncludedPermissions[3] = "storage.objects.create"
				} else {
					changed.Role.IncludedPermissions = changed.Role.IncludedPermissions[:2]
				}
				wire.HostAccessRequests[1].Body, _ = json.Marshal(changed)
			case "other-control-bucket", "other-environment":
				changed := binding
				if fault == "other-control-bucket" {
					changed.Condition.Expression = strings.ReplaceAll(changed.Condition.Expression, request.Configuration.ControlBucket(), "example-foreign-control")
				} else {
					changed.Condition.Expression = strings.ReplaceAll(changed.Condition.Expression, "/locks/"+request.Configuration.Environment()+".json", "/locks/foreign-environment.json")
				}
				wire.HostAccessRequests[2].Body, _ = json.Marshal(changed)
			case "other-bootstrap-object", "bootstrap-pin":
				var object BootstrapObjectBody
				if json.Unmarshal(wire.HostAccessRequests[0].Body, &object) != nil {
					t.Fatal("bootstrap object")
				}
				if fault == "bootstrap-pin" {
					object.SHA256 = strings.Repeat("9", 64)
				} else {
					object.Object = "bootstrap/other"
				}
				wire.HostAccessRequests[0].Body, _ = json.Marshal(object)
			case "other-resource":
				wire.HostAccessRequests[1].Project = "foreign-project"
			}
			wire.DocumentSHA256 = ""
			raw, _ := json.Marshal(wire)
			sum := sha256.Sum256(raw)
			wire.DocumentSHA256 = hex.EncodeToString(sum[:])
			raw, _ = json.Marshal(wire)
			if _, err := Parse(raw); err == nil {
				t.Fatal("expanded host access accepted")
			}
		})
	}
	var object BootstrapObjectBody
	if requests[0].ResourceID != "bootstrap-object" || json.Unmarshal(requests[0].Body, &object) != nil || object.Object != BootstrapObjectName(request.HostExecutor.BootstrapSHA256) ||
		object.Bucket != request.Configuration.ControlBucket() || !strings.Contains(binding.Condition.Expression, "/objects/"+object.Object+"'") {
		t.Fatal("bootstrap object not reviewed or not readable by the VM")
	}
	requests[0].Body[0] = 'X'
	if _, err := plan.HostAccessRequests(request.Now); err != nil {
		t.Fatal("caller mutated plan")
	}
	if _, err := plan.HostAccessRequests(request.Now.Add(request.Configuration.PlanValidity())); err == nil {
		t.Fatal("expired host access")
	}
}
