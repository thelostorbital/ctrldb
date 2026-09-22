// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPlannedSubnetVerificationBindsOriginalInsertAndRoute(t *testing.T) {
	for _, restore := range []bool{false, true} {
		name, resource := "main", "subnet"
		if restore {
			name, resource = "restore", "restore-subnet"
		}
		t.Run(name, func(t *testing.T) {
			f := plannedSubnetComposition(t, restore)
			target, prepared, err := f.client.observePlannedSubnetPreparation(context.Background(), f.plan, resource, f.parent, f.children, f.target.RequestID, f.at.Add(20*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			preparation, err := encodeSubnetPreparationReceipt(f.plan, resource, target, f.parent, f.children, prepared, f.at)
			if err != nil {
				t.Fatal(err)
			}
			dispatched, received := f.at.Add(time.Second), f.at.Add(3*time.Second)
			f.client.clock = func() time.Time { return f.at.Add(4 * time.Second) }
			var body provisionedSubnetBody
			if json.Unmarshal(target.Body, &body) != nil {
				t.Fatal("body")
			}
			_, raw, _, _ := subnetSubmissionFixture(t, "DONE")
			var op map[string]any
			if json.Unmarshal(raw, &op) != nil {
				t.Fatal("operation")
			}
			link := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/regions/" + target.Region + "/subnetworks/" + body.Name
			operationName := "operation-child"
			op["name"] = operationName
			op["selfLink"] = "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/regions/" + target.Region + "/operations/" + operationName
			op["targetId"] = "5003"
			op["targetLink"] = link
			op["clientOperationId"] = target.RequestID
			op["user"] = target.Account
			op["insertTime"] = dispatched.Add(250 * time.Millisecond)
			op["endTime"] = received.Add(-250 * time.Millisecond)
			response, _ := json.Marshal(op)
			parentURL := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/global/networks/" + f.parent.networkName
			subnet, _ := json.Marshal(map[string]any{"id": "5003", "name": body.Name, "selfLink": link, "region": "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/regions/" + target.Region, "network": parentURL, "creationTimestamp": dispatched.Add(500 * time.Millisecond), "description": body.Description, "ipCidrRange": body.CIDR, "privateIpGoogleAccess": true, "purpose": "PRIVATE", "stackType": "IPV4_ONLY"})
			var prior []networkRouteWire
			if json.Unmarshal(prepared.baseline.routes, &prior) != nil {
				t.Fatal("routes")
			}
			zero := uint64(0)
			added := networkRouteWire{ID: "7003", Name: "default-route-child", SelfLink: "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/global/routes/default-route-child", Network: parentURL, CreationTimestamp: dispatched.Add(500 * time.Millisecond), Destination: body.CIDR, NextHopNetwork: parentURL, Priority: &zero}
			routes := string(routeDeltaJSON(t, append(prior, added)))
			scriptResponse(t, f.sdk, "compute_operations_describe_"+operationName, string(response), 0)
			scriptResponse(t, f.sdk, "compute_networks_subnets_describe_5003", string(subnet), 0)
			for i := 13; i <= 15; i++ {
				scriptResponse(t, f.sdk, "compute_networks_describe_2001."+strconv.Itoa(i), string(prepared.baseline.parent), 0)
			}
			for i := 1; i <= 2; i++ {
				scriptResponse(t, f.sdk, "compute_routes_list."+strconv.Itoa(i), routes, 0)
			}
			proof, err := f.client.verifyPlannedSubnetSubmission(context.Background(), f.plan, resource, f.parent, f.children, target, preparation, response, dispatched, received)
			if err != nil || len(proof) == 0 {
				t.Fatal("original insert not verified", err)
			}
			var result struct {
				Schema, PlanSHA256, ResourceID, RequestID, PreparationSHA256, ResponseSHA256, ParentResponseHash, ProjectNumber, OperationID, SubnetID string
				Route                                                                                                                                  NetworkRouteEvidence
			}
			if json.Unmarshal(proof, &result) != nil || result.Schema != "DeploymentSubnetVerifiedV1" || result.ResourceID != resource || result.RequestID != target.RequestID || result.PreparationSHA256 != subnetReceiptSHA(preparation) || result.ResponseSHA256 != subnetReceiptSHA(response) || result.SubnetID != "5003" || result.Route.IncarnationID != "7003" {
				t.Fatal("verification omitted original identities")
			}
			before := len(commandLog(t, f.sdk))
			for _, bad := range []struct {
				name         string
				prep, result []byte
			}{
				{"foreign operation", preparation, []byte(strings.Replace(string(response), `"clientOperationId":"`+target.RequestID+`"`, `"clientOperationId":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"`, 1))},
				{"damaged preparation", []byte(strings.Replace(string(preparation), `"projectNumber":"123456789"`, `"projectNumber":"987654321"`, 1)), response},
				{"trailing response", preparation, append(bytes.Clone(response), []byte("{}")...)},
			} {
				t.Run(bad.name, func(t *testing.T) {
					if proof, err := f.client.verifyPlannedSubnetSubmission(context.Background(), f.plan, resource, f.parent, f.children, target, bad.prep, bad.result, dispatched, received); err == nil || len(proof) != 0 || len(commandLog(t, f.sdk)) != before {
						t.Fatal("invalid original evidence reached provider")
					}
				})
			}
			wrong := target
			wrong.RequestID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
			if proof, err := f.client.verifyPlannedSubnetSubmission(context.Background(), f.plan, resource, f.parent, f.children, wrong, preparation, response, dispatched, received); err == nil || len(proof) != 0 || len(commandLog(t, f.sdk)) != before {
				t.Fatal("wrong request entered provider readback")
			}
			if proof, err := f.client.verifyPlannedSubnetSubmission(context.Background(), f.plan, resource, f.parent, f.children, target, preparation, response, f.at.Add(-time.Second), received); err == nil || len(proof) != 0 || len(commandLog(t, f.sdk)) != before {
				t.Fatal("preparation preceded by dispatch")
			}
			f.client.clock = func() time.Time { return prepared.baseline.validUntil }
			if proof, err := f.client.verifyPlannedSubnetSubmission(context.Background(), f.plan, resource, f.parent, f.children, target, preparation, response, dispatched, received); err == nil || len(proof) != 0 || len(commandLog(t, f.sdk)) != before {
				t.Fatal("expired preparation entered provider readback")
			}
		})
	}
}
