// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

type maintenancePowerSDKFixture struct {
	Target   sdkInstancePowerIDTarget
	Requests []string
}

// Only the synthetic provider changes state here. Production numeric dispatch,
// operation parsing and repeated VM/disk readbacks run through the SDK boundary.
func maintenancePowerSDKReply(t *testing.T, s *storageFactorySDKState, raw []byte) any {
	t.Helper()
	var target sdkInstancePowerIDTarget
	if s.MaintenancePower == nil || json.Unmarshal(raw, &target) != nil || !target.valid() {
		t.Fatal("invalid maintenance power target")
	}
	want := s.MaintenancePower.Target
	want.RequestID, want.Action = target.RequestID, target.Action
	if target != want || slices.Contains(s.MaintenancePower.Requests, target.RequestID) {
		t.Fatal("foreign or repeated maintenance power request")
	}
	event := "maintenance-" + target.Action
	if slices.Contains(s.Events, event) || (target.Action == "start" && !slices.Contains(s.Events, "maintenance-stop")) {
		t.Fatal("repeated or out of order maintenance power action")
	}
	key := "compute_instances_describe_" + target.InstanceID
	// The emulated read carries the official request's fields mask.
	projection := "--format=json(" + googleInstancePower.fields() + ")"
	powerKey := key + "." + backupHash([]byte(projection))
	vmRaw, err := os.ReadFile(filepath.Join(s.SDK, "responses", powerKey))
	var vm map[string]any
	before, after := "RUNNING", "TERMINATED"
	if target.Action == "start" {
		before, after = after, before
	}
	if err != nil || json.Unmarshal(vmRaw, &vm) != nil || vm["id"] != target.InstanceID || vm["status"] != before {
		t.Fatal("power original VM state", err)
	}
	vm["status"] = after
	scriptResponse(t, s.SDK, powerKey, string(growthSourceJSON(t, vm)), 0)
	// Every official-client instance read (masked attachment and power
	// projections, unmasked teardown reads) sees this same provider document.
	scriptResponse(t, s.SDK, key, string(growthSourceJSON(t, vm)), 0)
	zone := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/zones/" + target.Zone
	name, id := "operation-maintenance-stop", "3101"
	if target.Action == "start" {
		name, id = "operation-maintenance-start", "3102"
	}
	stamp := s.now().Format(time.RFC3339Nano)
	op := map[string]any{"id": id, "name": name, "kind": "compute#operation", "selfLink": zone + "/operations/" + name,
		"zone": zone, "targetId": target.InstanceID, "targetLink": zone + "/instances/" + recordedPowerTarget(target.Action, target.InstanceID, vm["name"].(string)),
		"clientOperationId": target.RequestID, "user": target.Account, "operationType": target.Action,
		"status": "DONE", "progress": 100, "insertTime": stamp, "startTime": stamp, "endTime": stamp}
	scriptResponse(t, s.SDK, "compute_operations_describe_"+name, string(growthSourceJSON(t, op)), 0)
	s.MaintenancePower.Requests = append(s.MaintenancePower.Requests, target.RequestID)
	s.Events = append(s.Events, event)
	return op
}

func installMaintenancePowerSDK(t *testing.T, path string, expected instancePowerExpectation) {
	t.Helper()
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("power provider state", err)
	}
	h := expected.host
	key := "compute_instances_describe_" + h.Instance.ID
	raw, err = os.ReadFile(filepath.Join(state.SDK, "responses", key))
	var vm map[string]any
	if err != nil || json.Unmarshal(raw, &vm) != nil {
		t.Fatal("power VM fixture", err)
	}
	vm["deletionProtection"] = true
	vm["machineType"] = "https://www.googleapis.com/compute/v1/projects/" + h.Project + "/zones/" + h.Zone + "/machineTypes/" + expected.machineType
	projection := "--format=json(" + googleInstancePower.fields() + ")"
	scriptResponse(t, state.SDK, key+"."+backupHash([]byte(projection)), string(growthSourceJSON(t, vm)), 0)
	// Official-client reads apply their own field masks to the one provider
	// document, so it carries the protection and machine type too.
	scriptResponse(t, state.SDK, key, string(growthSourceJSON(t, vm)), 0)
	state.MaintenancePower = &maintenancePowerSDKFixture{Target: sdkInstancePowerIDTarget{
		Account: h.Account, Project: h.Project, Zone: h.Zone, InstanceID: h.Instance.ID}}
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestMaintenancePowerCycleThroughSDK(t *testing.T) {
	for _, fault := range []string{"none", "maintenance-power-uncertain"} {
		t.Run(fault, func(t *testing.T) { runMaintenancePowerSDK(t, fault) })
	}
}

func runMaintenancePowerSDK(t *testing.T, fault string) {
	t.Helper()
	b, review, now := originalMaintenanceFixture(t)
	f := growthReviewFixtureInputs{basis: b, now: now}
	c, path := growthControllerStorageSDK(t, f)
	growthControllerCapacitySDK(t, f, path)
	expected := instancePowerExpectation{b.source.host, b.source.boot, b.source.data, review.MachineType}
	installMaintenancePowerSDK(t, path, expected)
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("power state", err)
	}
	state.Fault = fault
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	for index, action := range []string{"stop", "start"} {
		target := sdkInstancePowerIDTarget{Account: review.Account, Project: review.Project, Zone: review.Zone,
			InstanceID: expected.host.Instance.ID, Action: action,
			RequestID: []string{"11111111-2222-4333-8444-555555555555", "11111111-2222-4333-8444-666666666666"}[index]}
		at := c.clock().UTC()
		raw, err := c.changeOriginalInstancePowerByID(context.Background(), target)
		if fault == "maintenance-power-uncertain" {
			if err != errInstancePowerID || !json.Valid(raw) {
				t.Fatal("uncertain power response lost", err)
			}
			// An ambiguous dispatch must not retry or proceed to START. Its
			// response is retained for investigation, not accepted as success.
			break
		}
		if err != nil {
			t.Fatal("power dispatch", err)
		}
		submission, err := parseInstancePowerSubmission(raw, target, at, c.clock().UTC())
		if err != nil {
			t.Fatal("power submission", err)
		}
		readback, err := c.observeOriginalInstancePower(context.Background(), submission, expected, review.ProjectNumber, c.clock().UTC().Add(30*time.Second), time.Millisecond)
		if err != nil || !readback.current(expected, action, c.clock().UTC()) {
			t.Fatal("power readback", err)
		}
	}
	raw, err = os.ReadFile(path)
	want := []string{"maintenance-stop", "maintenance-start"}
	if fault == "maintenance-power-uncertain" {
		want = want[:1]
	}
	if err != nil || json.Unmarshal(raw, &state) != nil ||
		!slices.Equal(state.Events, want) || len(state.MaintenancePower.Requests) != len(want) {
		t.Fatal("power dispatch count or ordering", err, state.Events)
	}
}
