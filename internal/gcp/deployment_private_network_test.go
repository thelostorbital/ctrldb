// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func privateNetworkSDKReply(t *testing.T, state *storageFactorySDKState, program string, payload []byte, persist func(), exit func(int)) (any, bool) {
	t.Helper()
	encode := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	project := func(key, fields string, value any) {
		scriptResponse(t, state.SDK, key+"."+backupHash([]byte("--format=json("+fields+")")), encode(value), 0)
	}
	switch program {
	case sdkNetworkCreateIAMProgram:
		var target networkCreateIAMTarget
		if json.Unmarshal(payload, &target) != nil || !target.valid() {
			t.Fatal("network IAM target")
		}
		overall, allow := "CAN_ACCESS", "GRANTED"
		if state.Fault == "network-denied" {
			overall, allow = "CANNOT_ACCESS", "NOT_GRANTED"
		}
		return json.RawMessage(networkCreateIAMFixture(t, target, overall, allow, "NOT_DENIED", "ALLOWED")), true
	case sdkSubnetPermissionsProgram:
		var target subnetPermissionsTarget
		if json.Unmarshal(payload, &target) != nil {
			t.Fatal("subnet IAM target")
		}
		var create diskLabelIAMWire
		if json.Unmarshal([]byte(networkCreateIAMFixture(t, networkCreateIAMTarget{target.Account, target.Project, target.Name}, "CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")), &create) != nil {
			t.Fatal("IAM fixture")
		}
		create.Context.Resource.Name = "projects/" + target.Project + "/regions/" + target.Region + "/subnetworks/" + target.Name
		create.Context.Resource.Type = "compute.subnetworks"
		create.Decision.Tuple.Permission = "compute.subnetworks.create"
		parent := create
		parent.Context.Resource.Name = "projects/" + target.Project + "/global/networks/" + target.NetworkID
		parent.Context.Resource.Type = "compute.networks"
		parent.Decision.Tuple.Resource = "//compute.googleapis.com/" + parent.Context.Resource.Name
		parent.Decision.Tuple.Permission = "compute.networks.updatePolicy"
		if (state.Fault == "network-subnet-denied" && state.Subnet == nil) || (state.Fault == "network-restore-denied" && state.Subnet != nil) {
			create.Decision.Overall = "CANNOT_ACCESS"
			create.Decision.Allow = "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
		// IAM evaluation right after the network's creation lags once.
		if state.Fault == "network-subnet-transient" && state.Subnet == nil && !state.TransientDenied {
			create.Decision.Overall = "CANNOT_ACCESS"
			create.Decision.Allow = "ALLOW_ACCESS_STATE_NOT_GRANTED"
			state.TransientDenied = true
			persist()
		}
		if state.Fault == "network-restore-primary-drift" && state.Subnet != nil {
			replaced := map[string]any{}
			for key, value := range state.Subnet {
				replaced[key] = value
			}
			replaced["id"] = "3999"
			scriptResponse(t, state.SDK, "compute_networks_subnets_describe_3001", encode(replaced), 0)
		}
		return subnetPermissionsWire{create, parent}, true
	case networkInsertProgram:
		var target sdkNetworkInsertTarget
		var body provisionedNetworkBody
		if json.Unmarshal(payload, &target) != nil || !target.valid() || json.Unmarshal(target.Body, &body) != nil || state.Network != nil {
			t.Fatal("network insert scope or replay")
		}
		at := state.now()
		base := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/global/"
		state.Network = map[string]any{"id": "2001", "name": body.Name, "selfLink": base + "networks/" + body.Name, "creationTimestamp": at, "description": body.Description, "autoCreateSubnetworks": false, "routingConfig": map[string]string{"routingMode": "REGIONAL"}, "mtu": 1460}
		state.Routes = []map[string]any{{"id": "8001", "name": "default-route-example-parent", "selfLink": base + "routes/default-route-example-parent", "network": base + "networks/" + body.Name, "creationTimestamp": at, "destRange": "0.0.0.0/0", "nextHopGateway": base + "gateways/default-internet-gateway", "priority": 1000, "tags": []string{}}}
		op := map[string]any{"kind": "compute#operation", "id": "9001", "name": "operation-example-network", "selfLink": base + "operations/operation-example-network", "targetId": "2001", "targetLink": base + "networks/" + body.Name, "operationType": "insert", "status": "DONE", "user": target.Account, "insertTime": at, "startTime": at, "endTime": at, "clientOperationId": target.RequestID, "progress": 100}
		scriptResponse(t, state.SDK, "compute_operations_describe_operation-example-network", encode(op), 0)
		project("compute_networks_describe_2001", submittedNetworkFields, state.Network)
		project("compute_networks_describe_2001", "id,name,selfLink,creationTimestamp", map[string]any{"id": "2001", "name": body.Name, "selfLink": state.Network["selfLink"], "creationTimestamp": at})
		scriptResponse(t, state.SDK, "compute_routes_list", encode(state.Routes), 0)
		scriptResponse(t, state.SDK, "compute_networks_list", encode([]any{map[string]any{"name": body.Name, "selfLink": state.Network["selfLink"]}}), 0)
		state.Events = append(state.Events, "network:2001")
		persist()
		if state.Fault == "network-uncertain" {
			_, _ = os.Stdout.Write([]byte(encode(op)))
			exit(23)
		}
		return op, true
	case subnetInsertProgram:
		var target sdkSubnetInsertTarget
		var body provisionedSubnetBody
		if json.Unmarshal(payload, &target) != nil || !target.valid() || json.Unmarshal(target.Body, &body) != nil || target.NetworkID != "2001" || state.Network == nil || state.RestoreSubnet != nil {
			t.Fatal("subnet insert scope or replay")
		}
		id, operationID, suffix := "3001", "9002", "subnet"
		if state.Subnet != nil {
			id, operationID, suffix = "3002", "9003", "restore-subnet"
		}
		opName := "operation-example-" + suffix
		routeID := "8002"
		if suffix == "restore-subnet" {
			routeID = "8003"
		}
		at := state.now()
		base := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/"
		region := base + "regions/" + target.Region
		path := region + "/subnetworks/" + body.Name
		subnet := map[string]any{"id": id, "name": body.Name, "selfLink": path, "region": region, "network": state.Network["selfLink"], "creationTimestamp": at, "description": body.Description, "ipCidrRange": body.CIDR, "privateIpGoogleAccess": true, "purpose": body.Purpose, "stackType": body.StackType}
		attachments := []string{path}
		if state.Subnet != nil {
			// Like the live provider, newest first (observed 2026-10-14).
			attachments = []string{path, state.Subnet["selfLink"].(string)}
		}
		state.Network["subnetworks"] = attachments
		state.Routes = append(state.Routes, map[string]any{"id": routeID, "name": "default-route-example-" + suffix, "selfLink": base + "global/routes/default-route-example-" + suffix, "network": state.Network["selfLink"], "creationTimestamp": at, "destRange": body.CIDR, "nextHopNetwork": state.Network["selfLink"], "priority": 0, "tags": []string{}})
		op := map[string]any{"kind": "compute#operation", "id": operationID, "name": opName, "selfLink": region + "/operations/" + opName, "targetId": id, "targetLink": path, "operationType": "insert", "status": "DONE", "user": target.Account, "insertTime": at, "startTime": at, "endTime": at, "clientOperationId": target.RequestID, "progress": 100, "region": region}
		scriptResponse(t, state.SDK, "compute_operations_describe_"+opName, encode(op), 0)
		scriptResponse(t, state.SDK, "compute_networks_subnets_describe_"+id, encode(subnet), 0)
		project("compute_networks_describe_2001", submittedNetworkFields, state.Network)
		scriptResponse(t, state.SDK, "compute_routes_list", encode(state.Routes), 0)
		state.Events = append(state.Events, suffix+":"+id)
		if suffix == "subnet" {
			state.Subnet = subnet
		} else {
			state.RestoreSubnet = subnet
		}
		inventory := []map[string]any{}
		for _, item := range []map[string]any{state.Subnet, state.RestoreSubnet} {
			if item != nil {
				inventory = append(inventory, map[string]any{"name": item["name"], "selfLink": item["selfLink"], "region": item["region"], "ipCidrRange": item["ipCidrRange"]})
			}
		}
		scriptResponse(t, state.SDK, "compute_networks_subnets_list", encode(inventory), 0)
		persist()
		if (state.Fault == "network-subnet-uncertain" && suffix == "subnet") || (state.Fault == "network-restore-uncertain" && suffix == "restore-subnet") {
			_, _ = os.Stdout.Write([]byte(encode(op)))
			exit(23)
		}
		return op, true
	}
	return routerSDKReply(t, state, program, payload, persist, exit)
}

func verifyPrivateNetworkFactory(t *testing.T, owner *approvedDeploymentOwnership, state *storageFactorySDKState, path, fault string) {
	t.Helper()
	if strings.HasPrefix(fault, "network-firewall") || (strings.HasPrefix(fault, "network-disks") || strings.HasPrefix(fault, "network-instance")) {
		verifyFirewallFactory(t, owner, state, path, fault)
		return
	}
	if strings.HasPrefix(fault, "network-services") {
		verifyServicesFactory(t, owner, state, path, fault)
		return
	}
	if strings.HasPrefix(fault, "network-identit") {
		verifyIdentityFactory(t, owner, state, path, fault)
		return
	}
	if strings.HasPrefix(fault, "network-egress") || strings.HasPrefix(fault, "network-address") {
		verifyRouterFactory(t, owner, state, path, fault)
		return
	}
	transient := fault == "network-subnet-transient"
	if transient {
		// Refused once, then granted: the stage completes like "network".
		fault = "network"
	}
	result, response, err := owner.createPrivateNetwork(context.Background())
	if err := owner.manager.Stop(context.Background()); err != nil {
		t.Fatal("stop", err)
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil {
		t.Fatal("provider fixture state")
	}
	// Later stages trust the primary subnet this run created and read back
	// (owner decision 2026-10-13); its replacement is left to the final
	// inventory at closure, so the restore subnet is still created.
	trusted := fault == "network-restore-primary-drift"
	if (err == nil) != (fault == "network" || trusted) {
		calls := commandLog(t, state.SDK)
		if len(calls) > 12 {
			calls = calls[len(calls)-12:]
		}
		t.Fatal("private network result", err, "events", state.Events, "last commands", calls)
	}
	networks, subnets := 1, 0
	if fault == "network-denied" {
		networks = 0
	}
	if fault == "network" || fault == "network-subnet-uncertain" || strings.HasPrefix(fault, "network-restore-") {
		subnets = 1
	}
	if (state.Network != nil) != (networks == 1) || (state.Subnet != nil) != (subnets == 1) {
		t.Fatal("unexpected dependency writes", state.Events)
	}
	if (state.RestoreSubnet != nil) != (fault == "network" || fault == "network-restore-uncertain" || trusted) {
		t.Fatal("unexpected restore subnet writes", state.Events)
	}
	if strings.HasSuffix(fault, "uncertain") && len(response) == 0 {
		t.Fatal("original uncertain provider response lost")
	}
	if transient && !state.TransientDenied {
		t.Fatal("transient refusal not served")
	}
	if fault == "network" {
		evidence := result.JSON()
		if !bytes.Contains(evidence, []byte("DeploymentNetworkVerifiedV1")) || !bytes.Contains(evidence, []byte("DeploymentSubnetVerifiedV1")) || !bytes.Contains(evidence, []byte("8001")) || !bytes.Contains(evidence, []byte("8002")) || !bytes.Contains(evidence, []byte("8003")) || !bytes.Contains(evidence, []byte("restore-subnet")) {
			t.Fatal("original resource/operation/route evidence missing")
		}
	} else if len(result.JSON()) != 0 && !trusted {
		t.Fatal("failure produced completion evidence")
	}
	before := fmt.Sprint(state.Events)
	if _, _, err := owner.createPrivateNetwork(context.Background()); err == nil {
		t.Fatal("private network replay")
	}
	raw, readErr = os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil || before != fmt.Sprint(state.Events) {
		t.Fatal("replay mutated provider")
	}
}

// Missing reviewed APIs are enabled once, before any network resource; an
// uncertain or failed enable stops with nothing created and is never retried.
func verifyServicesFactory(t *testing.T, owner *approvedDeploymentOwnership, state *storageFactorySDKState, path, fault string) {
	t.Helper()
	_, _, err := owner.createPrerequisites(context.Background(), false, false)
	if stopErr := owner.manager.Stop(context.Background()); stopErr != nil {
		t.Fatal(stopErr)
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil {
		t.Fatal("state")
	}
	if (err == nil) != (fault == "network-services") {
		t.Fatal("service enablement outcome", err, state.Events)
	}
	enables, networks := 0, 0
	for _, event := range state.Events {
		if event == "services:monitoring.googleapis.com,storagetransfer.googleapis.com" {
			enables++
		}
		if strings.HasPrefix(event, "network:") {
			networks++
		}
	}
	if enables != 1 || (fault == "network-services") != (networks == 1) || (fault != "network-services" && state.Network != nil) {
		t.Fatal("unexpected provider mutations", state.Events)
	}
	if fault == "network-services" && len(state.DisabledServices) != 0 {
		t.Fatal("services not enabled")
	}
	before := fmt.Sprint(state.Events)
	if _, _, again := owner.createPrerequisites(context.Background(), false, false); again == nil {
		t.Fatal("replayed enablement")
	}
	raw, readErr = os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil || before != fmt.Sprint(state.Events) {
		t.Fatal("retry mutated provider")
	}
}
