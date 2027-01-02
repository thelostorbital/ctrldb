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

type plannedSubnetCompositionFixture struct {
	client     *ReadClient
	sdk        string
	plan       provision.Plan
	parent     networkSubmission
	children   []subnetParentAttachment
	target     sdkSubnetInsertTarget
	at         time.Time
	fullParent string
}

func plannedSubnetComposition(t *testing.T, restore bool) plannedSubnetCompositionFixture {
	t.Helper()
	plan, parent, _ := plannedSubnetFixture(t)
	at := fixedClock().Add(10 * time.Second)
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	c.evidenceTTL = 30 * time.Second
	c.clock = func() time.Time { return at }
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	id := "subnet"
	if restore {
		id = "restore-subnet"
	}
	target, _, err := subnetTargetFromPlan(plan, id, parent, "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff", at)
	if err != nil {
		t.Fatal(err)
	}
	var body provisionedSubnetBody
	var networkBody provisionedNetworkBody
	if json.Unmarshal(target.Body, &body) != nil || json.Unmarshal(parent.target.Body, &networkBody) != nil {
		t.Fatal("fixture")
	}
	networkURL := "https://www.googleapis.com/compute/v1/projects/" + parent.target.Project + "/global/networks/" + parent.networkName
	created := parent.dispatchedAt.Add(500 * time.Millisecond)
	parentFields := map[string]any{"id": parent.networkID, "name": parent.networkName, "selfLink": networkURL, "creationTimestamp": created}
	minimal, _ := json.Marshal(parentFields)
	parentFields["description"] = networkBody.Description
	parentFields["autoCreateSubnetworks"] = false
	parentFields["routingConfig"] = map[string]string{"routingMode": "REGIONAL"}
	parentFields["mtu"] = 1460
	_, routes, _ := subnetRouteDeltaFixture(t, false)
	routes[0].Network = networkURL
	routes[0].CreationTimestamp = created
	inventory := "[]"
	var children []subnetParentAttachment
	if restore {
		main, _, err := subnetTargetFromPlan(plan, "subnet", parent, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", at)
		if err != nil {
			t.Fatal(err)
		}
		var mainBody provisionedSubnetBody
		if json.Unmarshal(main.Body, &mainBody) != nil {
			t.Fatal("fixture")
		}
		_, raw, _, _ := subnetSubmissionFixture(t, "DONE")
		var operation map[string]any
		if json.Unmarshal(raw, &operation) != nil {
			t.Fatal("fixture")
		}
		link := "https://www.googleapis.com/compute/v1/projects/" + main.Project + "/regions/" + main.Region + "/subnetworks/" + mainBody.Name
		dispatched, received := fixedClock().Add(5*time.Second), fixedClock().Add(8*time.Second)
		operation["clientOperationId"] = main.RequestID
		operation["targetId"] = "5001"
		operation["targetLink"] = link
		operation["insertTime"] = dispatched.Add(time.Second)
		operation["endTime"] = received.Add(-time.Second)
		raw, _ = json.Marshal(operation)
		submission, err := parseSubnetSubmission(raw, main, dispatched, received)
		if err != nil {
			t.Fatal(err)
		}
		var wire subnetSubmissionWire
		if json.Unmarshal(raw, &wire) != nil {
			t.Fatal("fixture")
		}
		subnet, _ := json.Marshal(map[string]any{"id": "5001", "name": mainBody.Name, "selfLink": link, "region": "https://www.googleapis.com/compute/v1/projects/" + main.Project + "/regions/" + main.Region, "network": networkURL, "description": mainBody.Description, "creationTimestamp": dispatched.Add(500 * time.Millisecond), "ipCidrRange": mainBody.CIDR, "privateIpGoogleAccess": true, "purpose": "PRIVATE", "stackType": "IPV4_ONLY"})
		canonical, err := matchSubmittedSubnet(subnet, submission, wire)
		if err != nil {
			t.Fatal(err)
		}
		encodedOp, _ := json.Marshal(wire)
		children = []subnetParentAttachment{{submission: submission, proof: subnetSubmissionReadback{operation: encodedOp, subnet: canonical, projectNumber: "123456789", observedAt: received, validUntil: at.Add(15 * time.Second), route: NetworkRouteEvidence{IncarnationID: "7002"}}}}
		parentFields["subnetworks"] = []string{link}
		scriptResponse(t, sdk, "compute_networks_subnets_describe_5001", string(subnet), 0)
		zero := uint64(0)
		routes = append(routes, networkRouteWire{ID: "7002", Name: "default-route-main", SelfLink: "https://www.googleapis.com/compute/v1/projects/example-project/global/routes/default-route-main", Network: networkURL, CreationTimestamp: dispatched.Add(500 * time.Millisecond), Destination: mainBody.CIDR, NextHopNetwork: networkURL, Priority: &zero})
		inv, _ := json.Marshal([]map[string]any{{"name": mainBody.Name, "region": "https://www.googleapis.com/compute/v1/projects/" + main.Project + "/regions/" + main.Region, "selfLink": link, "ipCidrRange": mainBody.CIDR}})
		inventory = string(inv)
	}
	full, _ := json.Marshal(parentFields)
	scriptResponseSequence(t, sdk, "compute_networks_describe_2001", string(full), string(full), string(full), string(minimal), string(minimal), string(minimal), string(minimal), string(minimal), string(minimal), string(full), string(full), string(full))
	scriptResponse(t, sdk, "compute_operations_describe_operation-example", string(parent.response), 0)
	scriptResponse(t, sdk, "compute_routes_list", string(routeDeltaJSON(t, routes)), 0)
	scriptResponse(t, sdk, "compute_networks_subnets_list", inventory, 0)
	_, permission := subnetPermissionsFixture(t)
	permission = strings.ReplaceAll(permission, "ctrldb-example-subnet", body.Name)
	python := filepath.Join(t.TempDir(), "python")
	if err := os.WriteFile(python, []byte("#!/bin/sh\nprintf '%s' '"+permission+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
	scriptResponse(t, sdk, "info", string(info), 0)
	return plannedSubnetCompositionFixture{c, sdk, plan, parent, children, target, at, string(full)}
}

func TestPlannedSubnetPreparationComposition(t *testing.T) {
	for _, restore := range []bool{false, true} {
		for _, fault := range []string{"none", "late parent drift", "late operation drift", "canceled"} {
			name := "main/" + fault
			if restore {
				name = "restore/" + fault
			}
			t.Run(name, func(t *testing.T) {
				f := plannedSubnetComposition(t, restore)
				if fault == "late parent drift" {
					scriptResponse(t, f.sdk, "compute_networks_describe_2001.12", strings.Replace(f.fullParent, `"mtu":1460`, `"mtu":1500`, 1), 0)
				}
				if fault == "late operation drift" {
					scriptResponseSequence(t, f.sdk, "compute_operations_describe_operation-example", string(f.parent.response), string(f.parent.response), string(f.parent.response), strings.Replace(string(f.parent.response), `"id":"3001"`, `"id":"3999"`, 1))
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				id := "subnet"
				if restore {
					id = "restore-subnet"
				}
				target, proof, err := f.client.observePlannedSubnetPreparation(ctx, f.plan, id, f.parent, f.children, f.target.RequestID, f.at.Add(20*time.Second))
				if fault == "none" {
					until := f.at.Add(20 * time.Second)
					if restore {
						until = f.at.Add(15 * time.Second)
					}
					if err != nil || !proof.validFor(target, f.at) || subnetRouteTargetDigest(target) != subnetRouteTargetDigest(f.target) || !proof.baseline.validUntil.Equal(until) {
						t.Fatal("composition failed", err)
					}
				} else if err == nil || target.valid() || len(proof.inventory) != 0 {
					t.Fatal("partial evidence escaped", err)
				}
				calls := commandLog(t, f.sdk)
				if fault == "canceled" && len(calls) != 0 {
					t.Fatal("canceled dispatch")
				}
				parents, children, operations, routes, inventories := 0, 0, 0, 0, 0
				for _, call := range calls {
					if strings.Contains(call, "networks describe") {
						parents++
					}
					if strings.Contains(call, "subnets describe") {
						children++
					}
					if strings.Contains(call, "operations describe") {
						operations++
					}
					if strings.Contains(call, "routes list") {
						routes++
					}
					if strings.Contains(call, "subnets list") {
						inventories++
					}
					if strings.Contains(call, " create ") || strings.Contains(call, " delete ") || strings.Contains(call, "operations list") {
						t.Fatal("mutation or operation discovery")
					}
				}
				if fault == "none" && (parents != 12 || operations != 4 || routes != 4 || inventories != 2 || (restore && children != 4) || (!restore && children != 0)) {
					t.Fatal("missing composition reads", parents, children, operations, routes, inventories)
				}
			})
		}
	}
}

func TestPlannedSubnetPreparationRejectsReusedChildUUIDBeforeDiscovery(t *testing.T) {
	f := plannedSubnetComposition(t, true)
	target, proof, err := f.client.observePlannedSubnetPreparation(context.Background(), f.plan, "restore-subnet", f.parent, f.children, f.children[0].submission.target.RequestID, f.at.Add(20*time.Second))
	if err == nil || target.valid() || len(proof.inventory) != 0 || len(commandLog(t, f.sdk)) != 0 {
		t.Fatal("reused child request dispatched")
	}
}
