// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPlannedNetworkVerificationBindsOriginalOperationAndRoute(t *testing.T) {
	c, sdk, plan := plannedNetworkPreparationFixture(t)
	const uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	prepared, err := c.observePlannedNetworkPreparation(context.Background(), plan, uuid, fixedClock().Add(20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	dispatched, received := fixedClock().Add(time.Second), fixedClock().Add(3*time.Second)
	c.clock = func() time.Time { return fixedClock().Add(4 * time.Second) }
	var body provisionedNetworkBody
	if json.Unmarshal(prepared.target.Body, &body) != nil {
		t.Fatal("reviewed body")
	}
	_, original, _, _ := networkSubmissionFixture(t, "DONE")
	var operation map[string]any
	if json.Unmarshal(original, &operation) != nil {
		t.Fatal("operation fixture")
	}
	operationName := "operation-child"
	networkURL := "https://www.googleapis.com/compute/v1/projects/" + prepared.target.Project + "/global/networks/" + body.Name
	operation["name"] = operationName
	operation["selfLink"] = "https://www.googleapis.com/compute/v1/projects/" + prepared.target.Project + "/global/operations/" + operationName
	operation["targetLink"] = networkURL
	operation["clientOperationId"] = uuid
	operation["insertTime"] = dispatched.Add(250 * time.Millisecond)
	operation["status"] = "RUNNING"
	operation["progress"] = 0
	delete(operation, "endTime")
	response, _ := json.Marshal(operation)
	operation["status"] = "DONE"
	operation["progress"] = 100
	operation["endTime"] = received.Add(500 * time.Millisecond)
	completed, _ := json.Marshal(operation)
	network, _ := json.Marshal(map[string]any{"id": "2001", "name": body.Name, "selfLink": networkURL, "creationTimestamp": dispatched.Add(500 * time.Millisecond), "description": body.Description, "autoCreateSubnetworks": false, "routingConfig": map[string]string{"routingMode": "REGIONAL"}, "mtu": 1460})
	priority := uint64(1000)
	route := networkRouteWire{ID: "7001", Name: "default-route-child", SelfLink: "https://www.googleapis.com/compute/v1/projects/" + prepared.target.Project + "/global/routes/default-route-child", Network: networkURL, CreationTimestamp: dispatched.Add(500 * time.Millisecond), Destination: "0.0.0.0/0", Gateway: "https://www.googleapis.com/compute/v1/projects/" + prepared.target.Project + "/global/gateways/default-internet-gateway", Priority: &priority}
	scriptResponseSequence(t, sdk, "compute_operations_describe_"+operationName, string(response), string(completed), string(completed), string(completed))
	scriptResponse(t, sdk, "compute_networks_describe_2001", string(network), 0)
	scriptResponse(t, sdk, "compute_routes_list", string(routeDeltaJSON(t, []networkRouteWire{route})), 0)
	proof, err := c.verifyPlannedNetworkSubmission(context.Background(), plan, prepared, response, dispatched, received)
	if err != nil || len(proof) == 0 {
		t.Fatal("original network not verified", err)
	}
	var result struct {
		Schema, PlanSHA256, RequestID, PreparationSHA256, ResponseSHA256, ProjectNumber, OperationID, NetworkID string
		Route                                                                                                   NetworkRouteEvidence
	}
	if json.Unmarshal(proof, &result) != nil || result.Schema != "DeploymentNetworkVerifiedV1" || result.RequestID != uuid || result.PreparationSHA256 != networkReceiptSHA(prepared.document) || result.ResponseSHA256 != networkReceiptSHA(response) || result.NetworkID != "2001" || result.Route.IncarnationID != "7001" {
		t.Fatal("proof omitted original identities")
	}
	assertDeploymentNetworkHandoff(t, c, sdk, plan, prepared, response, proof, dispatched, received)
	operationReads := 0
	for _, call := range commandLog(t, sdk) {
		if strings.Contains(call, "compute operations describe "+operationName+" ") {
			operationReads++
		}
		if strings.Contains(call, " operations list") || strings.Contains(call, " create ") || strings.Contains(call, " delete ") {
			t.Fatal("wait rediscovered or mutated provider")
		}
	}
	if operationReads != 4 {
		t.Fatal("did not wait on only the original operation", operationReads)
	}
	// A route readback failure must return the completed original operation for
	// the control journal, without treating the network as verified.
	operationKey := "compute_operations_describe_" + operationName
	if err := os.WriteFile(filepath.Join(sdk, "responses", operationKey+".count"), []byte("0"), 0o600); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, operationKey+".1", string(completed), 0)
	scriptResponse(t, sdk, operationKey+".2", string(completed), 0)
	scriptResponse(t, sdk, "compute_routes_list", "[]", 0)
	partial, err := c.verifyPlannedNetworkSubmission(context.Background(), plan, prepared, response, dispatched, received)
	var observed struct {
		Schema, OperationID, NetworkID string
		Operation                      struct{ Status string }
	}
	if err == nil || json.Unmarshal(partial, &observed) != nil || observed.Schema != "DeploymentNetworkOperationObservedV1" || observed.OperationID != "3001" || observed.NetworkID != "2001" || observed.Operation.Status != "DONE" {
		t.Fatal("completed original operation was lost on route failure", err)
	}
	before := len(commandLog(t, sdk))
	for _, bad := range []struct {
		name     string
		prep     plannedNetworkPreparation
		response []byte
		sent     time.Time
	}{
		{"foreign UUID", prepared, []byte(strings.Replace(string(response), `"clientOperationId":"`+uuid+`"`, `"clientOperationId":"11111111-2222-4333-8444-555555555555"`, 1)), dispatched},
		{"trailing response", prepared, append(bytes.Clone(response), []byte("{}")...), dispatched},
		{"early dispatch", prepared, response, fixedClock().Add(-time.Second)},
		{"damaged preparation", func() plannedNetworkPreparation {
			p := prepared
			p.document = bytes.Clone(p.document)
			p.document[0] = '!'
			return p
		}(), response, dispatched},
	} {
		t.Run(bad.name, func(t *testing.T) {
			if got, err := c.verifyPlannedNetworkSubmission(context.Background(), plan, bad.prep, bad.response, bad.sent, received); err == nil || len(got) != 0 || len(commandLog(t, sdk)) != before {
				t.Fatal("invalid original evidence reached provider")
			}
		})
	}
	c.clock = func() time.Time { return prepared.validUntil }
	if got, err := c.verifyPlannedNetworkSubmission(context.Background(), plan, prepared, response, dispatched, received); err == nil || len(got) != 0 || len(commandLog(t, sdk)) != before {
		t.Fatal("expired preparation reached provider")
	}
}
