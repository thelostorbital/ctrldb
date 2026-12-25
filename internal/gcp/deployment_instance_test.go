// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func instanceSDKReply(t *testing.T, state *storageFactorySDKState, program string, payload []byte, persist func(), exit func(int)) (any, bool) {
	t.Helper()
	if program != instanceInsertProgram {
		if output, ok := escrowSDKReply(t, state, program, payload, persist, exit); ok {
			return output, true
		}
		if output, ok := backupStorageSDKReply(t, state, program, payload, persist, exit); ok {
			return output, true
		}
		return hostAccessSDKReply(t, state, program, payload, persist, exit)
	}
	var target sdkInstanceInsertTarget
	var vm map[string]any
	if json.Unmarshal(payload, &target) != nil || !target.valid() || json.Unmarshal(target.Body, &vm) != nil || len(state.Disks) != 2 || state.Instance != nil || target.NetworkID != fmt.Sprint(state.Network["id"]) || target.SubnetID != fmt.Sprint(state.Subnet["id"]) {
		t.Fatal("VM original insertion target")
	}
	at := state.now()
	base := "https://www.googleapis.com/compute/v1/"
	zone := base + "projects/" + target.Project + "/zones/" + target.Zone
	name := vm["name"].(string)
	id := "8101"
	vm["id"], vm["selfLink"], vm["zone"], vm["creationTimestamp"], vm["status"] = id, zone+"/instances/"+name, zone, at, "RUNNING"
	vm["machineType"] = base + vm["machineType"].(string)
	for i, item := range vm["disks"].([]any) {
		attached := item.(map[string]any)
		source := attached["source"].(string)
		disk := state.Disks[source[strings.LastIndexByte(source, '/')+1:]]
		if disk == nil || fmt.Sprint(disk["id"]) != []string{target.BootDiskID, target.DataDiskID}[i] {
			t.Fatal("VM original disk")
		}
		attached["source"] = base + attached["source"].(string)
		attached["index"] = i
		disk["users"] = []string{vm["selfLink"].(string)}
		observed := map[string]any{}
		for k, v := range disk {
			observed[k] = v
		}
		if state.Fault == "network-instance-foreign-disk" && i == 1 {
			observed["users"] = []string{zone + "/instances/foreign"}
		}
		raw, _ := json.Marshal(observed)
		scriptResponse(t, state.SDK, "compute_disks_describe_"+fmt.Sprint(disk["id"]), string(raw), 0)
	}
	nic := vm["networkInterfaces"].([]any)[0].(map[string]any)
	nic["network"] = base + nic["network"].(string)
	nic["subnetwork"] = base + nic["subnetwork"].(string)
	delete(nic, "accessConfigs")
	state.Address["status"], state.Address["users"] = "IN_USE", []string{vm["selfLink"].(string)}
	raw, _ := json.Marshal(state.Address)
	scriptResponse(t, state.SDK, "compute_addresses_describe_"+fmt.Sprint(state.Address["id"]), string(raw), 0)
	opName := "operation-example-instance"
	op := map[string]any{"kind": "compute#operation", "id": "9201", "name": opName, "selfLink": zone + "/operations/" + opName, "targetId": id, "targetLink": vm["selfLink"], "zone": zone, "operationType": "insert", "status": "DONE", "user": target.Account, "insertTime": at, "startTime": at, "endTime": at, "clientOperationId": target.RequestID, "progress": 100}
	raw, _ = json.Marshal(op)
	scriptResponse(t, state.SDK, "compute_operations_describe_"+opName, string(raw), 0)
	if state.Router != nil {
		encoded, _ := json.Marshal(state.Router["nats"])
		var nats []provisionedRouterNAT
		if json.Unmarshal(encoded, &nats) != nil || len(nats) != 1 {
			t.Fatal("VM NAT fixture")
		}
		mappings := []map[string]string{{"natIp": "203.0.113.11", "usage": "IN_USE", "mode": "AUTO"}}
		if state.Fault == "network-instance-nat-overrun" {
			mappings = append(mappings, map[string]string{"natIp": "203.0.113.12", "usage": "IN_USE", "mode": "AUTO"})
		}
		encoded, _ = json.Marshal(map[string]any{"result": []any{map[string]any{"natName": nats[0].Name, "natIpInfoMappings": mappings}}})
		scriptResponse(t, state.SDK, "compute_routers_get-nat-ip-info_4001", string(encoded), 0)
	}
	if strings.HasPrefix(state.Fault, "network-instance-access") {
		scriptResponse(t, state.SDK, "iam_roles_list", "[]", 0)
		scriptResponse(t, state.SDK, "projects_get-iam-policy_"+target.Project, `{"bindings":[{"role":"roles/viewer","members":["user:other@example.invalid"]}],"etag":"AQAB","version":3}`, 0)
	}
	state.Instance = vm
	state.Events = append(state.Events, "instance:"+id)
	observed := map[string]any{}
	for k, v := range vm {
		observed[k] = v
	}
	if state.Fault == "network-instance-replaced" {
		observed["id"] = "8999"
	}
	raw, _ = json.Marshal(observed)
	scriptResponse(t, state.SDK, "compute_instances_describe_"+id, string(raw), 0)
	persist()
	if state.Fault == "network-instance-uncertain" {
		raw, _ = json.Marshal(op)
		_, _ = os.Stdout.Write(raw)
		exit(23)
	}
	return op, true
}

func verifyInstanceFactory(t *testing.T, owner *approvedDeploymentOwnership, result *approvedDeploymentPrerequisites, state *storageFactorySDKState, path, fault string) {
	t.Helper()
	if os.Getenv("CTRLDB_TEST_INSTANCE_PROVIDER_LATENCY") != "" && fault == "network-instance" {
		if !state.RealClock {
			t.Fatal("instance latency requires real clock")
		}
		instanceLatencyStage.Store(true)
		defer instanceLatencyStage.Store(false)
	}
	var response []byte
	var err error
	if fault == "network-instance" {
		type outcome struct {
			raw []byte
			err error
		}
		done := make(chan outcome, 1)
		go func() { raw, callErr := result.createInstance(context.Background()); done <- outcome{raw, callErr} }()
		deadline := time.Now().Add(10 * time.Second)
		for {
			result.provider.mu.Lock()
			started := result.provider.instanceStarted
			result.provider.mu.Unlock()
			if started {
				break
			}
			if !time.Now().Before(deadline) {
				t.Fatal("VM call did not start")
			}
			time.Sleep(time.Millisecond)
		}
		if _, duplicate := result.createInstance(context.Background()); duplicate == nil {
			t.Fatal("concurrent VM call accepted")
		}
		finished := <-done
		response, err = finished.raw, finished.err
	} else {
		response, err = result.createInstance(context.Background())
	}

	if strings.HasPrefix(fault, "network-instance-access") {
		if err != nil || len(result.Instance.JSON()) == 0 {
			t.Fatal("host access VM prerequisite", err)
		}
		verifyHostAccessFactory(t, owner, result, state, path, fault)
		return
	}
	if stopErr := owner.manager.Stop(context.Background()); stopErr != nil {
		t.Fatal(stopErr)
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil {
		t.Fatal("VM state")
	}
	if (err == nil) != (fault == "network-instance") {
		t.Fatal("VM outcome", err, state.Events)
	}
	if (state.Instance != nil) != (fault != "network-instance-denied") || len(result.DataDisk.JSON()) == 0 {
		t.Fatal("VM intended stage not reached", err, state.Events)
	}
	if (len(result.Instance.JSON()) > 0) != (fault == "network-instance") {
		t.Fatal("VM completion evidence")
	}
	if fault == "network-instance-uncertain" && len(response) == 0 {
		t.Fatal("uncertain VM response lost")
	}
	before := fmt.Sprint(state.Events)
	if _, again := result.createInstance(context.Background()); again == nil {
		t.Fatal("VM replay")
	}
	raw, readErr = os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil || before != fmt.Sprint(state.Events) {
		t.Fatal("VM replay wrote")
	}
}

func TestInstanceInheritedPermissionContextIsClosed(t *testing.T) {
	good := sdkIAMContextTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789", Probe: IAMProbe{Principal: "operator@example.invalid", Permission: "compute.instances.setLabels", FullResourceName: "//cloudresourcemanager.googleapis.com/projects/example-project", ResourceName: "projects/example-project/zones/us-central1-a/instances/ctrldb-example-node", ResourceType: "compute.googleapis.com/Instance", ResourceService: "compute.googleapis.com"}}
	for _, permission := range []string{"compute.instances.setMetadata", "compute.instances.setTags", "compute.instances.setLabels", "compute.instances.setServiceAccount", "compute.instances.setDeletionProtection"} {
		good.Probe.Permission = permission
		if !good.valid() {
			t.Fatal("closed future VM permission refused", permission)
		}
	}
	for _, change := range []func(*sdkIAMContextTarget){
		func(v *sdkIAMContextTarget) { v.Probe.Permission = "compute.instances.delete" },
		func(v *sdkIAMContextTarget) {
			v.Probe.ResourceName = "projects/foreign-project/zones/us-central1-a/instances/ctrldb-example-node"
		},
		func(v *sdkIAMContextTarget) {
			v.Probe.ResourceName = "projects/example-project/zones/us-central1-a/disks/ctrldb-example-node"
		},
		func(v *sdkIAMContextTarget) {
			v.Probe.ResourceName = "projects/example-project/zones/us-central1/instances/ctrldb-example-node"
		},
		func(v *sdkIAMContextTarget) {
			v.Probe.ResourceName = "projects/example-project/zones/us-central1-a/instances/8101"
		},
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe parent policy substitution accepted")
		}
	}
}

func TestInstanceSDKFixturePreservesOriginalReadback(t *testing.T) {
	plan, _, _ := plannedCostFixture(t)
	request, err := plan.InstanceRequest(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	state := storageFactorySDKState{SDK: sdk, ClockStart: fixedClock().Add(-time.Second), WallStart: time.Now(), Firewall: map[string]any{"id": "7001"}, Network: map[string]any{"id": "2001"}, Subnet: map[string]any{"id": "3001"}, Address: map[string]any{"id": "5001"}}
	for _, kind := range []string{"boot-disk", "data-disk"} {
		r, err := plan.DiskRequest(kind, fixedClock())
		if err != nil {
			t.Fatal(err)
		}
		target := sdkDiskInsertTarget{"operator@example.invalid", r.Project, r.Zone, "11111111-2222-4333-8444-555555555555", r.Body}
		payload, _ := json.Marshal(target)
		if _, ok := diskSDKReply(t, &state, diskInsertProgram, payload, func() {}, func(int) { t.Fatal("disk fixture exited") }); !ok {
			t.Fatal("disk fixture unhandled")
		}
	}
	target := sdkInstanceInsertTarget{Account: "operator@example.invalid", Project: request.Project, Zone: request.Zone, RequestID: "11111111-2222-4333-8444-555555555555", Body: request.Body, NetworkID: "2001", SubnetID: "3001", BootDiskID: "7101", DataDiskID: "7102"}
	payload, _ := json.Marshal(target)
	result, ok := instanceSDKReply(t, &state, instanceInsertProgram, payload, func() {}, func(int) { t.Fatal("VM fixture exited") })
	if !ok {
		t.Fatal("VM fixture unhandled")
	}
	raw, _ := json.Marshal(result)
	submission, err := parseInstanceSubmission(raw, target, fixedClock().Add(-2*time.Second), fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	observed, err := c.observeSubmittedInstance(context.Background(), submission, request)
	if err != nil || !observed.matches(submission, fixedClock()) {
		t.Fatal("original VM readback", err)
	}
}

// Sanitized real SDK586 responses retain all four access decisions and exact
// future-child context. This proves response compatibility, not VM creation.
func TestInstanceInheritedPermissionProviderResponses(t *testing.T) {
	raw, err := os.ReadFile("testdata/instance-inherited-permissions.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 5 {
		t.Fatal("provider fixture")
	}
	for i, permission := range []string{"compute.instances.setTags", "compute.instances.setLabels", "compute.instances.setServiceAccount", "compute.instances.setDeletionProtection", "compute.instances.setMetadata"} {
		target := sdkIAMContextTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789", Probe: IAMProbe{Principal: "operator@example.invalid", Permission: permission, FullResourceName: "//cloudresourcemanager.googleapis.com/projects/example-project", ResourceName: "projects/example-project/zones/us-central1-a/instances/ctrldb-example-node", ResourceType: "compute.googleapis.com/Instance", ResourceService: "compute.googleapis.com"}}
		if _, err := parseBackupAccessDecision(rows[i], target, backupAccessGranted); err != nil {
			t.Fatal(permission, err)
		}
	}
}

var instanceLatencyStage atomic.Bool

// Reproduce the measured VM permission latency with the real ownership clock.
// Only VM preparation and execution are delayed; plan/network setup stays fast.
func TestApprovedInstanceWithLiveLatencyThroughSDK(t *testing.T) {
	latency, err := time.ParseDuration(os.Getenv("CTRLDB_TEST_PROVIDER_LATENCY"))
	if err != nil || latency <= 0 {
		t.Skip("set CTRLDB_TEST_PROVIDER_LATENCY to run")
	}
	t.Setenv("CTRLDB_TEST_INSTANCE_PROVIDER_LATENCY", latency.String())
	if path := os.Getenv("CTRLDB_TEST_PROCESS_TRACE"); path != "" {
		traceProviderProcesses(t, path)
	}
	savedTrace := processTrace
	processTrace = func(args []string, mutation string) {
		if savedTrace != nil {
			savedTrace(args, mutation)
		}
		if !instanceLatencyStage.Load() {
			return
		}
		time.Sleep(latency)
		if len(args) > 4 && args[2] == "-c" && args[3] == sdkIAMContextBatchProgram {
			var target sdkIAMContextBatchTarget
			if json.Unmarshal([]byte(args[len(args)-1]), &target) == nil && len(target.Probes) > 0 && target.Probes[0].StepID == "instance" {
				time.Sleep(24 * time.Second)
			}
		}
	}
	t.Cleanup(func() { processTrace = savedTrace })
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance"})
}
