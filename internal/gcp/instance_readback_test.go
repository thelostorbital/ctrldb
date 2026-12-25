// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func instanceReadbackFixture(t *testing.T) (instanceSubmission, provision.InstanceCreationRequest, []byte, []byte, time.Time) {
	t.Helper()
	target, dispatched, received, operation := instanceSubmissionFixture(t)
	op, err := json.Marshal(operation)
	if err != nil {
		t.Fatal(err)
	}
	s, err := parseInstanceSubmission(op, target, dispatched, received)
	if err != nil {
		t.Fatal(err)
	}
	plan, _, _ := plannedCostFixture(t)
	var planned struct {
		InstanceRequest *provision.InstanceCreationRequest `json:"instanceRequest"`
	}
	if json.Unmarshal(plan.JSON(), &planned) != nil || planned.InstanceRequest == nil || string(planned.InstanceRequest.Body) != string(target.Body) {
		t.Fatal("reviewed instance request changed")
	}
	var vm map[string]any
	if json.Unmarshal(target.Body, &vm) != nil {
		t.Fatal("decode VM request")
	}
	base := "https://www.googleapis.com/compute/v1/"
	vm["id"] = "4001"
	vm["selfLink"] = base + "projects/" + target.Project + "/zones/" + target.Zone + "/instances/" + s.instanceName
	vm["zone"] = base + "projects/" + target.Project + "/zones/" + target.Zone
	vm["creationTimestamp"] = dispatched.Add(2 * time.Second).Format(time.RFC3339Nano)
	vm["status"] = "RUNNING"
	vm["machineType"] = base + vm["machineType"].(string)
	for i, value := range vm["disks"].([]any) {
		disk := value.(map[string]any)
		disk["source"] = base + disk["source"].(string)
		disk["index"] = i
	}
	nic := vm["networkInterfaces"].([]any)[0].(map[string]any)
	nic["network"] = base + nic["network"].(string)
	nic["subnetwork"] = base + nic["subnetwork"].(string)
	delete(nic, "accessConfigs") // Empty repeated field is omitted by Compute.
	encoded, err := json.Marshal(vm)
	if err != nil {
		t.Fatal(err)
	}
	return s, *planned.InstanceRequest, encoded, op, received.Add(5 * time.Second)
}

func TestInstanceReadbackBindsPrivateProtectedVM(t *testing.T) {
	s, request, vm, op, now := instanceReadbackFixture(t)
	canonical, identity, err := matchInstanceReadback(vm, s, now)
	if err != nil || len(canonical) == 0 || identity.ID != s.instanceID || identity.Name != s.instanceName {
		t.Fatal("VM identity or shape not bound", err)
	}
	if _, err := matchCompletedInstanceOperation(op, s, identity, now); err != nil {
		t.Fatal("original completed operation not bound", err)
	}
	var withoutProgress map[string]any
	if json.Unmarshal(op, &withoutProgress) != nil {
		t.Fatal("operation fixture")
	}
	delete(withoutProgress, "progress")
	noProgress, _ := json.Marshal(withoutProgress)
	if _, err := matchCompletedInstanceOperation(noProgress, s, identity, now); err != nil {
		t.Fatal("completed Compute operation with optional progress omitted was rejected", err)
	}
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	c.clock = func() time.Time { return now }
	scriptResponse(t, sdk, "compute_instances_describe_"+s.instanceID, string(vm), 0)
	scriptResponse(t, sdk, "compute_operations_describe_"+s.operationName, string(op), 0)
	observed, err := c.observeSubmittedInstance(context.Background(), s, request)
	if err != nil || !observed.matches(s, now) || observed.matches(s, observed.validUntil) {
		t.Fatal("repeated VM/operation readback failed", err)
	}
	vmReads, opReads := 0, 0
	for _, call := range commandLog(t, sdk) {
		if strings.Contains(call, "compute instances describe ") {
			vmReads++
			// The emulated command carries the official request's fields mask.
			if !strings.Contains(call, "describe "+s.instanceID+" ") || !strings.Contains(call, "--format=json("+googleInstanceReadbackFields+")") ||
				!strings.Contains(googleInstanceReadbackFields, "networkInterfaces(network,subnetwork,networkIP,stackType,accessConfigs,ipv6AccessConfigs)") ||
				!strings.Contains(googleInstanceReadbackFields, ",terminationTime,") || !strings.Contains(googleInstanceReadbackFields, "resourceStatus(scheduling(terminationTimestamp))") {
				t.Fatal("VM read used name or truncated projection", call)
			}
		}
		if strings.Contains(call, "compute operations describe ") {
			opReads++
			if !strings.Contains(call, "describe "+s.operationName+" ") {
				t.Fatal("wrong operation read", call)
			}
		}
		if strings.Contains(call, " instances list ") || strings.Contains(call, " insert ") || strings.Contains(call, " delete ") {
			t.Fatal("readback listed or mutated", call)
		}
	}
	if vmReads != 2 || opReads != 2 {
		t.Fatal("incomplete repeated readback", vmReads, opReads)
	}
}

func TestInstanceReadbackRejectsUnsafeOrContradictoryVM(t *testing.T) {
	s, _, good, _, now := instanceReadbackFixture(t)
	for name, mutate := range map[string]func(map[string]any){
		"replacement": func(v map[string]any) { v["id"] = "4002" },
		"wrong disk": func(v map[string]any) {
			v["disks"].([]any)[1].(map[string]any)["source"] = "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/disks/foreign"
		},
		"disk auto delete": func(v map[string]any) { v["disks"].([]any)[1].(map[string]any)["autoDelete"] = true },
		"public IPv4": func(v map[string]any) {
			v["networkInterfaces"].([]any)[0].(map[string]any)["accessConfigs"] = []any{map[string]any{"type": "ONE_TO_ONE_NAT"}}
		},
		"public IPv6": func(v map[string]any) {
			v["networkInterfaces"].([]any)[0].(map[string]any)["ipv6AccessConfigs"] = []any{map[string]any{"type": "DIRECT_IPV6"}}
		},
		"other network": func(v map[string]any) {
			v["networkInterfaces"].([]any)[0].(map[string]any)["network"] = "https://www.googleapis.com/compute/v1/projects/example-project/global/networks/foreign"
		},
		"wrong identity": func(v map[string]any) {
			v["serviceAccounts"].([]any)[0].(map[string]any)["email"] = "foreign@example-project.iam.gserviceaccount.com"
		},
		"unprotected":        func(v map[string]any) { v["deletionProtection"] = false },
		"missing protection": func(v map[string]any) { delete(v, "deletionProtection") },
		"run duration": func(v map[string]any) {
			v["scheduling"].(map[string]any)["maxRunDuration"] = map[string]any{"seconds": "3600"}
		},
		"termination time": func(v map[string]any) {
			v["scheduling"].(map[string]any)["terminationTime"] = "2026-09-24T12:00:00Z"
		},
		"termination action": func(v map[string]any) {
			v["scheduling"].(map[string]any)["instanceTerminationAction"] = "DELETE"
		},
		"termination timestamp": func(v map[string]any) {
			v["resourceStatus"] = map[string]any{"scheduling": map[string]any{"terminationTimestamp": "2026-09-24T12:00:00Z"}}
		},
		"metadata changed": func(v map[string]any) {
			v["metadata"].(map[string]any)["items"].([]any)[4].(map[string]any)["value"] = "echo injected"
		},
		"reservation default": func(v map[string]any) { delete(v, "reservationAffinity") },
		"unknown":             func(v map[string]any) { v["unexpected"] = "synthetic" },
		"alias":               func(v map[string]any) { v["ID"] = v["id"]; delete(v, "id") },
	} {
		t.Run(name, func(t *testing.T) {
			var vm map[string]any
			if json.Unmarshal(good, &vm) != nil {
				t.Fatal("fixture")
			}
			mutate(vm)
			raw, _ := json.Marshal(vm)
			if _, _, err := matchInstanceReadback(raw, s, now); err == nil {
				t.Fatal("unsafe VM accepted")
			}
		})
	}
	if _, _, err := matchInstanceReadback(append(good, []byte(`{}`)...), s, now); err == nil {
		t.Fatal("trailing VM accepted")
	}
}

func TestInstanceCompletedOperationRejectsReplacementAndChangedHistory(t *testing.T) {
	s, _, vm, original, now := instanceReadbackFixture(t)
	_, identity, err := matchInstanceReadback(vm, s, now)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(map[string]any){
		"replacement ID":      func(v map[string]any) { v["targetId"] = "4002" },
		"other operation":     func(v map[string]any) { v["id"] = "3002" },
		"changed insert time": func(v map[string]any) { v["insertTime"] = s.dispatchedAt.Add(2 * time.Second).Format(time.RFC3339Nano) },
		"changed start time":  func(v map[string]any) { v["startTime"] = s.dispatchedAt.Add(4 * time.Second).Format(time.RFC3339Nano) },
		"pending":             func(v map[string]any) { v["status"] = "RUNNING"; delete(v, "endTime") },
		"failed":              func(v map[string]any) { v["error"] = map[string]any{"errors": []any{map[string]any{"code": "FAILED"}}} },
		"unknown":             func(v map[string]any) { v["credentials"] = "synthetic-secret" },
	} {
		t.Run(name, func(t *testing.T) {
			var changed map[string]any
			if json.Unmarshal(original, &changed) != nil {
				t.Fatal("fixture")
			}
			mutate(changed)
			raw, _ := json.Marshal(changed)
			if _, err := matchCompletedInstanceOperation(raw, s, identity, now); err == nil {
				t.Fatal("contradictory completed operation accepted")
			}
		})
	}
}

func TestInstanceReadbackRefusesDriftAndProviderFailure(t *testing.T) {
	for _, fault := range []string{"replacement", "operation drift", "provider denied", "wrong request", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			s, request, vm, op, now := instanceReadbackFixture(t)
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			c.clock = func() time.Time { return now }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "replacement":
				scriptResponseSequence(t, sdk, "compute_instances_describe_"+s.instanceID, string(vm), strings.Replace(string(vm), `"id":"4001"`, `"id":"4002"`, 1))
			case "provider denied":
				scriptResponse(t, sdk, "compute_instances_describe_"+s.instanceID, "SYNTHETIC_SECRET_VALUE", 1)
			default:
				scriptResponse(t, sdk, "compute_instances_describe_"+s.instanceID, string(vm), 0)
			}
			if fault == "operation drift" {
				scriptResponseSequence(t, sdk, "compute_operations_describe_"+s.operationName, string(op), strings.Replace(string(op), `"id":"3001"`, `"id":"3002"`, 1))
			} else {
				scriptResponse(t, sdk, "compute_operations_describe_"+s.operationName, string(op), 0)
			}
			if fault == "wrong request" {
				request.Body = json.RawMessage(`{"name":"foreign"}`)
			}
			if fault == "canceled" {
				cancel()
			}
			observed, err := c.observeSubmittedInstance(ctx, s, request)
			if err == nil || !observed.observedAt.IsZero() || strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("ambiguous VM was accepted or leaked provider output", err)
			}
			if (fault == "wrong request" || fault == "canceled") && len(commandLog(t, sdk)) != 0 {
				t.Fatal("invalid input reached provider")
			}
			if (fault == "replacement" || fault == "operation drift") && len(observed.operation) == 0 {
				t.Fatal("completed original operation evidence lost")
			}
		})
	}
}
