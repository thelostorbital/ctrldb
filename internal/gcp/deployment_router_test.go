// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func routerSDKReply(t *testing.T, state *storageFactorySDKState, program string, payload []byte, persist func(), exit func(int)) (any, bool) {
	t.Helper()
	encode := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	switch program {
	case sdkRouterPermissionsProgram:
		var target routerPermissionsTarget
		if json.Unmarshal(payload, &target) != nil || !target.valid() {
			t.Fatal("router permissions target")
		}
		out, ok := privateNetworkSDKReply(t, state, sdkSubnetPermissionsProgram, payload, persist, exit)
		if !ok {
			t.Fatal("permission fixture")
		}
		wire := out.(subnetPermissionsWire)
		wire.Create.Context.Resource.Name = "projects/" + target.Project + "/regions/" + target.Region + "/routers/" + target.Name
		wire.Create.Context.Resource.Type = "compute.routers"
		wire.Create.Decision.Tuple.Permission = "compute.routers.create"
		if state.Fault == "network-egress-denied" {
			wire.Create.Decision.Overall = "CANNOT_ACCESS"
			wire.Create.Decision.Allow = "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
		return routerPermissionsWire(wire), true
	case routerInsertProgram:
		var target sdkRouterInsertTarget
		var body provisionedRouterBody
		if json.Unmarshal(payload, &target) != nil || !target.valid() || json.Unmarshal(target.Body, &body) != nil || state.Router != nil || state.RestoreSubnet == nil || target.NetworkID != "2001" || fmt.Sprint(target.SubnetIDs) != "[3001 3002]" {
			t.Fatal("router target or replay")
		}
		at := state.now()
		region := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/regions/" + target.Region
		path := region + "/routers/" + body.Name
		state.Router = map[string]any{"id": "4001", "name": body.Name, "selfLink": path, "creationTimestamp": at, "region": region, "network": state.Network["selfLink"], "description": body.Description, "nats": []natReadback{{provisionedRouterNAT: body.NATs[0], EffectiveWait: 30}}}
		op := map[string]any{"kind": "compute#operation", "id": "9004", "name": "operation-example-router", "selfLink": region + "/operations/operation-example-router", "targetId": "4001", "targetLink": path, "operationType": "insert", "status": "DONE", "user": target.Account, "insertTime": at, "startTime": at, "endTime": at, "clientOperationId": target.RequestID, "progress": 100, "region": region}
		scriptResponse(t, state.SDK, "compute_operations_describe_operation-example-router", encode(op), 0)
		observed := map[string]any{}
		for key, value := range state.Router {
			observed[key] = value
		}
		if state.Fault == "network-egress-replaced" {
			observed["id"] = "4999"
		}
		// The SDK JSON printer sorts nested NAT keys; raw NAT bytes become part
		// of the canonical router receipt, so model the actual printer here.
		printed, err := legacyProjectPolicyJSON([]byte(encode(observed)))
		if err != nil {
			t.Fatal(err)
		}
		scriptResponse(t, state.SDK, "compute_routers_describe_4001", string(printed), 0)
		scriptResponse(t, state.SDK, "compute_routers_get-nat-ip-info_4001", encode(map[string]any{"result": []any{map[string]any{"natName": body.NATs[0].Name, "natIpInfoMappings": []any{map[string]string{"natIp": "203.0.113.11", "usage": "UNUSED", "mode": "AUTO"}}}}}), 0)
		state.Events = append(state.Events, "router:4001", "nat:auto:203.0.113.11")
		persist()
		if state.Fault == "network-egress-uncertain" {
			_, _ = os.Stdout.Write([]byte(encode(op)))
			exit(23)
		}
		return op, true
	}
	return addressSDKReply(t, state, program, payload, persist, exit)
}
func verifyRouterFactory(t *testing.T, owner *approvedDeploymentOwnership, state *storageFactorySDKState, path, fault string) {
	t.Helper()
	network, router, address, response, err := owner.createNetworking(context.Background(), true)
	if stopErr := owner.manager.Stop(context.Background()); stopErr != nil {
		t.Fatal(stopErr)
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil {
		t.Fatal("fixture state")
	}
	if (err == nil) != (fault == "network-egress") {
		paths, _ := filepath.Glob(filepath.Join(owner.storage.gate.journal.directory.Path(), "deployment-address-*"))
		for _, f := range paths {
			b, e := os.ReadFile(f)
			if e != nil {
				continue
			}
			var w struct {
				Schema             string
				Response, Evidence []byte
				Succeeded          bool
			}
			if json.Unmarshal(b, &w) == nil {
				t.Log("address journal", filepath.Base(f), w.Schema, "response", string(w.Response), "proof bytes", len(w.Evidence), "succeeded", w.Succeeded)
			}
		}
		t.Fatal("router result", err, "events", state.Events)
	}
	if (state.Router != nil) != (fault != "network-egress-denied") || state.RestoreSubnet == nil {
		t.Fatal("unexpected dependent writes", err, state.Events)
	}
	if (fault == "network-egress-uncertain" || fault == "network-address-uncertain") && len(response) == 0 {
		t.Fatal("original uncertain response lost")
	}
	if fault == "network-egress" {
		seenNAT := false
		for _, command := range commandLog(t, state.SDK) {
			if strings.HasPrefix(command, "compute routers get-nat-ip-info ") {
				seenNAT = true
				if !strings.Contains(command, "--format=json ") && !strings.HasSuffix(command, "--format=json") {
					t.Fatal("NAT inventory must retain full response", command)
				}
			}
		}
		// Production reads the NAT inventory through the Compute client; the
		// unprojected response is the full inventory.
		if !seenNAT && compositeRequested(path, "GET", `compute\.googleapis\.com/compute/v1/projects/[a-z0-9-]+/regions/[a-z0-9-]+/routers/[0-9]+/getNatIpInfo`, func(query string) bool { return !strings.Contains(query, "fields=") }) {
			seenNAT = true
		}
		if !seenNAT {
			t.Fatal("NAT inventory not read")
		}
		proof := router.JSON()
		if len(address.JSON()) == 0 || len(network.JSON()) == 0 || !bytes.Contains(proof, []byte("DeploymentRouterVerifiedV1")) || !bytes.Contains(proof, []byte("203.0.113.11")) {
			t.Fatal("original router/NAT evidence absent")
		}
	} else if !strings.HasPrefix(fault, "network-address") && len(router.JSON()) != 0 {
		t.Fatal("failed router marked verified")
	}
	if strings.HasPrefix(fault, "network-address") {
		if len(router.JSON()) == 0 || len(address.JSON()) != 0 || (state.Address != nil) != (fault != "network-address-denied") {
			t.Fatal("invalid dependent outcome", state.Events)
		}
	}
	before := fmt.Sprint(state.Events)
	if _, _, _, _, again := owner.createNetworking(context.Background(), true); again == nil {
		t.Fatal("egress replay")
	}
	raw, readErr = os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil || before != fmt.Sprint(state.Events) {
		t.Fatal("replay mutated provider")
	}
}
