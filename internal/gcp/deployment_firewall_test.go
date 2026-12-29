// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func firewallSDKReply(t *testing.T, state *storageFactorySDKState, program string, payload []byte, persist func(), exit func(int)) (any, bool) {
	t.Helper()
	if program != firewallInsertProgram {
		return diskSDKReply(t, state, program, payload, persist, exit)
	}
	var target sdkFirewallInsertTarget
	var body provisionedFirewallBody
	if json.Unmarshal(payload, &target) != nil || !target.valid() || json.Unmarshal(target.Body, &body) != nil || target.NetworkID != "2001" || state.Identities["host-identity"].Email != body.TargetServiceAccounts[0] || state.Identities["transfer-identity"].UniqueID != "6002" || state.Firewall != nil {
		t.Fatal("firewall target or replay")
	}
	at := state.now()
	prefix := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/global"
	raw, _ := json.Marshal(body)
	if json.Unmarshal(raw, &state.Firewall) != nil {
		t.Fatal("body")
	}
	state.Firewall["id"] = "7001"
	state.Firewall["kind"] = "compute#firewall"
	state.Firewall["network"] = state.Network["selfLink"]
	state.Firewall["selfLink"] = prefix + "/firewalls/" + body.Name
	state.Firewall["creationTimestamp"] = at
	state.Firewall["logConfig"] = map[string]any{"enable": true, "metadata": "INCLUDE_ALL_METADATA"}
	op := map[string]any{"kind": "compute#operation", "id": "9006", "name": "operation-example-firewall", "selfLink": prefix + "/operations/operation-example-firewall", "targetId": "7001", "targetLink": state.Firewall["selfLink"], "operationType": "insert", "status": "DONE", "user": target.Account, "insertTime": at, "startTime": at, "endTime": at, "clientOperationId": target.RequestID, "progress": 100}
	raw, _ = json.Marshal(op)
	scriptResponse(t, state.SDK, "compute_operations_describe_operation-example-firewall", string(raw), 0)
	observed := map[string]any{}
	for k, v := range state.Firewall {
		observed[k] = v
	}
	if state.Fault == "network-firewall-replaced" {
		observed["id"] = "7999"
	}
	if state.Fault == "network-firewall-broad" {
		observed["sourceRanges"] = []string{"0.0.0.0/0"}
	}
	raw, _ = json.Marshal(observed)
	scriptResponse(t, state.SDK, "compute_firewall-rules_describe_7001", string(raw), 0)
	state.Events = append(state.Events, "firewall:7001")
	persist()
	if state.Fault == "network-firewall-uncertain" {
		raw, _ = json.Marshal(op)
		_, _ = os.Stdout.Write(raw)
		exit(23)
	}
	return op, true
}
func verifyFirewallFactory(t *testing.T, owner *approvedDeploymentOwnership, state *storageFactorySDKState, path, fault string) {
	t.Helper()
	result, _, err := owner.createPrerequisites(context.Background(), true, true)
	if err != nil {
		raw, _ := os.ReadFile(path)
		_ = json.Unmarshal(raw, state)
		if result.provider != nil {
			t.Log("failure timing", "now", owner.store.read.clock().UTC(), "prepared until", result.provider.until, "price until", owner.storage.gate.until)
		}
		t.Fatal("firewall prerequisites", err, "synthetic provider events", state.Events)
	}
	if strings.HasPrefix(fault, "network-disks") || strings.HasPrefix(fault, "network-instance") {
		if _, err := result.createAdminFirewall(context.Background()); err != nil {
			t.Fatal("disk firewall prerequisite", err)
		}
		verifyDiskFactory(t, owner, &result, state, path, fault)
		return
	}
	var response []byte
	if fault == "network-firewall" {
		type outcome struct {
			raw []byte
			err error
		}
		done := make(chan outcome, 1)
		go func() {
			raw, callErr := result.createAdminFirewall(context.Background())
			done <- outcome{raw, callErr}
		}()
		deadline := time.Now().Add(10 * time.Second)
		for {
			result.provider.mu.Lock()
			started := result.provider.firewallStarted
			result.provider.mu.Unlock()
			if started {
				break
			}
			if !time.Now().Before(deadline) {
				t.Fatal("firewall call did not start")
			}
			time.Sleep(time.Millisecond)
		}
		if _, duplicate := result.createAdminFirewall(context.Background()); duplicate == nil {
			t.Fatal("concurrent firewall call accepted")
		}
		completed := <-done
		response, err = completed.raw, completed.err
	} else {
		response, err = result.createAdminFirewall(context.Background())
	}
	if stopErr := owner.manager.Stop(context.Background()); stopErr != nil {
		t.Fatal(stopErr)
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil {
		t.Fatal("state")
	}
	if (err == nil) != (fault == "network-firewall") {
		t.Fatal("firewall outcome", err, state.Events)
	}
	if len(state.Identities) != 2 {
		t.Fatal("firewall fault not reached")
	}
	expected := fault != "network-firewall-denied"
	if (state.Firewall != nil) != expected {
		t.Fatal("unexpected firewall writes")
	}
	if (len(result.Firewall.JSON()) != 0) != (fault == "network-firewall") {
		t.Fatal("invalid completion evidence")
	}
	if fault == "network-firewall-uncertain" && len(response) == 0 {
		t.Fatal("uncertain response lost")
	}
	before := fmt.Sprint(state.Events)
	if _, again := result.createAdminFirewall(context.Background()); again == nil {
		t.Fatal("replayed firewall")
	}
	raw, readErr = os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil || before != fmt.Sprint(state.Events) {
		t.Fatal("replay wrote")
	}
}
