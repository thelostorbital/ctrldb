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
	"testing"
	"time"
)

func diskSDKReply(t *testing.T, state *storageFactorySDKState, program string, payload []byte, persist func(), exit func(int)) (any, bool) {
	t.Helper()
	if program == sdkDiskLabelIAMProgram {
		var target diskLabelIAMTarget
		if json.Unmarshal(payload, &target) != nil || !target.valid() {
			t.Fatal("disk label target")
		}
		overall, allow := "CAN_ACCESS", "GRANTED"
		if state.Fault == "network-disks-denied" && len(state.Disks) == 1 {
			overall, allow = "CANNOT_ACCESS", "NOT_GRANTED"
		}
		return json.RawMessage(diskLabelFixture(t, target, overall, allow, "NOT_DENIED", "ALLOWED")), true
	}
	if program != diskInsertProgram {
		return instanceSDKReply(t, state, program, payload, persist, exit)
	}
	var target sdkDiskInsertTarget
	var body provisionedDiskBody
	if json.Unmarshal(payload, &target) != nil || !target.valid() || json.Unmarshal(target.Body, &body) != nil || state.Firewall == nil || state.Disks[body.Name] != nil {
		t.Fatal("disk target, prerequisite or replay")
	}
	kind, id, operation := "boot-disk", "7101", "9101"
	if body.SourceImage == "" {
		kind, id, operation = "data-disk", "7102", "9102"
	}
	if (kind == "boot-disk" && len(state.Disks) != 0) || (kind == "data-disk" && len(state.Disks) != 1) {
		t.Fatal("disk order")
	}
	at := state.now()
	zone := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/zones/" + target.Zone
	encoded, _ := json.Marshal(body)
	disk := map[string]any{}
	if json.Unmarshal(encoded, &disk) != nil {
		t.Fatal("body")
	}
	disk["id"], disk["selfLink"], disk["zone"], disk["creationTimestamp"], disk["status"] = id, zone+"/disks/"+body.Name, zone, at, "READY"
	disk["type"] = "https://www.googleapis.com/compute/v1/" + body.Type
	if kind == "boot-disk" {
		disk["sourceImage"] = "https://www.googleapis.com/compute/v1/" + body.SourceImage
		disk["sourceImageId"] = "12345"
	}
	if state.Disks == nil {
		state.Disks = map[string]map[string]any{}
	}
	state.Disks[body.Name] = disk
	opName := "operation-example-" + kind
	op := map[string]any{"kind": "compute#operation", "id": operation, "name": opName, "selfLink": zone + "/operations/" + opName, "targetId": id, "targetLink": disk["selfLink"], "zone": zone, "operationType": "insert", "status": "DONE", "user": target.Account, "insertTime": at, "startTime": at, "endTime": at, "clientOperationId": target.RequestID, "progress": 100}
	raw, _ := json.Marshal(op)
	scriptResponse(t, state.SDK, "compute_operations_describe_"+opName, string(raw), 0)
	narrow := map[string]any{}
	for k, v := range op {
		if k != "kind" && k != "startTime" && k != "progress" {
			narrow[k] = v
		}
	}
	if state.Fault == "network-disks-operation-drift" && kind == "data-disk" {
		narrow["insertTime"] = at.Add(-time.Nanosecond)
	}
	raw, _ = json.Marshal(narrow)
	scriptResponse(t, state.SDK, "compute_operations_describe_"+opName+"."+backupHash([]byte("--format=json("+diskInsertionProjection+")")), string(raw), 0)
	observed := map[string]any{}
	for k, v := range disk {
		observed[k] = v
	}
	if state.Fault == "network-disks-replaced" && kind == "data-disk" {
		observed["id"] = "7999"
	}
	raw, _ = json.Marshal(observed)
	scriptResponse(t, state.SDK, "compute_disks_describe_"+id, string(raw), 0)
	state.Events = append(state.Events, kind+":"+id)
	persist()
	if state.Fault == "network-disks-uncertain" && kind == "data-disk" {
		raw, _ = json.Marshal(op)
		_, _ = os.Stdout.Write(raw)
		exit(23)
	}
	return op, true
}
func verifyDiskFactory(t *testing.T, owner *approvedDeploymentOwnership, result *approvedDeploymentPrerequisites, state *storageFactorySDKState, path, fault string) {
	t.Helper()
	response, err := result.createDisks(context.Background())
	if strings.HasPrefix(fault, "network-instance") {
		if err != nil {
			t.Log("failure timing", "now", owner.store.read.clock().UTC(), "prepared until", result.provider.until, "price until", owner.storage.gate.until)
			t.Fatal("VM disk prerequisites", err)
		}
		verifyInstanceFactory(t, owner, result, state, path, fault)
		return
	}

	if stopErr := owner.manager.Stop(context.Background()); stopErr != nil {
		t.Fatal(stopErr)
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil {
		t.Fatal("disk state")
	}
	if (err == nil) != (fault == "network-disks") {
		t.Fatal("disk outcome", err, state.Events)
	}
	want := 2
	if fault == "network-disks-denied" {
		want = 1
	}
	if len(state.Disks) != want || len(result.BootDisk.JSON()) == 0 {
		t.Fatal("disk stage not reached", err, state.Events)
	}
	if (len(result.DataDisk.JSON()) != 0) != (fault == "network-disks") {
		t.Fatal("disk completion evidence")
	}
	if fault == "network-disks-uncertain" && len(response) == 0 {
		t.Fatal("uncertain response lost")
	}
	before := fmt.Sprint(state.Events)
	if _, again := result.createDisks(context.Background()); again == nil {
		t.Fatal("disk pair replay")
	}
	raw, readErr = os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil || before != fmt.Sprint(state.Events) {
		t.Fatal("replay wrote")
	}
}

func TestDiskSDKFixturePreservesOriginalReadback(t *testing.T) {
	plan, _, _ := plannedCostFixture(t)
	req, err := plan.DiskRequest("boot-disk", fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	state := storageFactorySDKState{SDK: sdk, ClockStart: fixedClock().Add(-time.Second), WallStart: time.Now(), Firewall: map[string]any{"id": "7001"}}
	target := sdkDiskInsertTarget{"operator@example.invalid", req.Project, req.Zone, "11111111-2222-4333-8444-555555555555", req.Body}
	payload, _ := json.Marshal(target)
	result, handled := diskSDKReply(t, &state, diskInsertProgram, payload, func() {}, func(code int) { t.Fatalf("fixture exit %d", code) })
	if !handled {
		t.Fatal("unhandled")
	}
	raw, _ := json.Marshal(result)
	s, err := parseDiskSubmission(raw, target, fixedClock().Add(-2*time.Second), fixedClock())
	if err != nil {
		t.Fatal("submission", err)
	}
	observed, err := c.observeSubmittedDisk(context.Background(), s, req)
	if err != nil {
		t.Fatal("original readback", err)
	}
	if len(observed.disk.JSON()) == 0 || len(observed.operation) == 0 {
		t.Fatal("incomplete readback")
	}
}
