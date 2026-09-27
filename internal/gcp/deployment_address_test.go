// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func addressSDKReply(t *testing.T, state *storageFactorySDKState, program string, payload []byte, persist func(), exit func(int)) (any, bool) {
	t.Helper()
	encode := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	switch program {
	case sdkAddressPermissionsProgram:
		var target addressPermissionsTarget
		if json.Unmarshal(payload, &target) != nil || !target.valid() {
			t.Fatal("address permission target")
		}
		// Build real parser inputs with the exact future-address and numeric subnet tuples.
		adapted, _ := json.Marshal(subnetPermissionsTarget{Account: target.Account, Project: target.Project, Region: target.Region, Name: target.Name, NetworkID: target.SubnetID})
		out, ok := privateNetworkSDKReply(t, state, sdkSubnetPermissionsProgram, adapted, persist, exit)
		if !ok {
			t.Fatal("permission fixture")
		}
		w := out.(subnetPermissionsWire)
		w.Create.Context.Resource.Name = "projects/" + target.Project + "/regions/" + target.Region + "/addresses/" + target.Name
		w.Create.Context.Resource.Type = "compute.addresses"
		w.Create.Decision.Tuple.Permission = "compute.addresses.createInternal"
		w.Parent.Context.Resource.Name = "projects/" + target.Project + "/regions/" + target.Region + "/subnetworks/" + target.SubnetID
		w.Parent.Context.Resource.Type = "compute.subnetworks"
		w.Parent.Decision.Tuple.Resource = "//compute.googleapis.com/" + w.Parent.Context.Resource.Name
		w.Parent.Decision.Tuple.Permission = "compute.subnetworks.use"
		if state.Fault == "network-address-denied" {
			w.Create.Decision.Overall = "CANNOT_ACCESS"
			w.Create.Decision.Allow = "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
		return addressPermissionsWire(w), true
	case addressInsertProgram:
		var target sdkAddressInsertTarget
		var body provisionedAddressBody
		if json.Unmarshal(payload, &target) != nil || !target.valid() || json.Unmarshal(target.Body, &body) != nil || target.SubnetID != "3001" || state.Router == nil || state.Address != nil {
			t.Fatal("address target or replay")
		}
		at := state.ClockStart.Add(time.Since(state.WallStart) / 10).UTC()
		region := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/regions/" + target.Region
		path := region + "/addresses/" + body.Name
		state.Address = map[string]any{"id": "5001", "name": body.Name, "selfLink": path, "creationTimestamp": at, "region": region, "description": body.Description, "address": body.Address, "addressType": "INTERNAL", "subnetwork": state.Subnet["selfLink"], "purpose": "GCE_ENDPOINT", "status": "RESERVED", "networkTier": "PREMIUM", "ipVersion": "IPV4"}
		op := map[string]any{"kind": "compute#operation", "id": "9005", "name": "operation-example-address", "selfLink": region + "/operations/operation-example-address", "targetId": "5001", "targetLink": path, "operationType": "insert", "status": "DONE", "user": target.Account, "insertTime": at, "startTime": at, "endTime": at, "clientOperationId": target.RequestID, "progress": 100, "region": region}
		scriptResponse(t, state.SDK, "compute_operations_describe_operation-example-address", encode(op), 0)
		observed := map[string]any{}
		for k, v := range state.Address {
			observed[k] = v
		}
		if state.Fault == "network-address-replaced" {
			observed["id"] = "5999"
		}
		scriptResponse(t, state.SDK, "compute_addresses_describe_5001", encode(observed), 0)
		state.Events = append(state.Events, "address:5001")
		persist()
		if state.Fault == "network-address-uncertain" {
			_, _ = os.Stdout.Write([]byte(encode(op)))
			exit(23)
		}
		return op, true
	}
	return identitySDKReply(t, state, program, payload, persist, exit)
}
