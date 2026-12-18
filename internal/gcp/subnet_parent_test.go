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
)

func subnetParentFixture(t *testing.T) (networkSubmission, string, string, subnetParentAttachment) {
	t.Helper()
	parent, op, network := submittedNetworkFixture(t)
	var w networkSubmissionWire
	if json.Unmarshal([]byte(op), &w) != nil {
		t.Fatal("fixture")
	}
	parent.dispatchedAt = parent.dispatchedAt.Add(-time.Hour)
	parent.receivedAt = parent.receivedAt.Add(-time.Hour)
	w.InsertTime = w.InsertTime.Add(-time.Hour)
	w.EndTime = w.EndTime.Add(-time.Hour)
	var provider map[string]json.RawMessage
	if json.Unmarshal([]byte(op), &provider) != nil {
		t.Fatal("fixture")
	}
	provider["insertTime"], _ = json.Marshal(w.InsertTime)
	provider["endTime"], _ = json.Marshal(w.EndTime)
	raw, err := json.Marshal(provider)
	if err != nil {
		t.Fatal(err)
	}
	parent, err = parseNetworkSubmission(raw, parent.target, parent.dispatchedAt, parent.receivedAt)
	if err != nil {
		t.Fatal(err)
	}
	var nw submittedNetworkWire
	if json.Unmarshal([]byte(network), &nw) != nil {
		t.Fatal("fixture")
	}
	nw.Created = nw.Created.Add(-time.Hour)
	networkRaw, err := json.Marshal(nw)
	if err != nil {
		t.Fatal(err)
	}
	child, childOp, subnet, _ := submittedSubnetFixture(t)
	oldUUID := child.target.RequestID
	child.target.RequestID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	childOp = strings.ReplaceAll(childOp, oldUUID, child.target.RequestID)
	child, err = parseSubnetSubmission([]byte(childOp), child.target, child.dispatchedAt, child.receivedAt)
	if err != nil {
		t.Fatal(err)
	}
	var sw subnetSubmissionWire
	if json.Unmarshal([]byte(childOp), &sw) != nil {
		t.Fatal("fixture")
	}
	canonical, err := matchSubmittedSubnet([]byte(subnet), child, sw)
	if err != nil {
		t.Fatal(err)
	}
	canonicalOp, err := json.Marshal(sw)
	if err != nil {
		t.Fatal(err)
	}
	proof := subnetSubmissionReadback{operation: canonicalOp, subnet: canonical, projectNumber: "123456789", observedAt: fixedClock(), validUntil: fixedClock().Add(20 * time.Second), route: NetworkRouteEvidence{IncarnationID: "7003"}}
	return parent, string(raw), string(networkRaw), subnetParentAttachment{child, proof}
}

func TestSubnetParentVerifiesOriginalOperationAndAttachment(t *testing.T) {
	for _, fault := range []string{"none", "no child", "extra child", "missing child", "child replacement", "child drift", "parent replacement", "network drift", "operation drift", "pending", "denied", "expired", "clock reversal", "project drift", "stale proof", "wrong proof", "wrong parent", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			c.evidenceTTL = 30 * time.Second
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			parent, op, network, child := subnetParentFixture(t)
			children := []subnetParentAttachment{child}
			if fault == "no child" {
				children = nil
			} else {
				network = strings.Replace(network, `"id":`, `"subnetworks":["https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/ctrldb-example-subnet"],"id":`, 1)
			}
			nextOp, nextNetwork, subnet := op, network, string(child.proof.subnet)
			switch fault {
			case "extra child":
				network = strings.Replace(network, `"subnetworks":[`, `"subnetworks":["foreign",`, 1)
			case "missing child":
				network = strings.Replace(network, `"subnetworks":["https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/ctrldb-example-subnet"],`, "", 1)
			case "child replacement":
				subnet = strings.Replace(subnet, `"id":"5001"`, `"id":"5999"`, 1)
			case "child drift":
				subnet = strings.Replace(subnet, `"privateIpGoogleAccess":true`, `"privateIpGoogleAccess":false`, 1)
			case "parent replacement":
				network = strings.Replace(network, `"id":"2001"`, `"id":"2999"`, 1)
			case "network drift":
				nextNetwork = strings.Replace(network, `"mtu":1460`, `"mtu":1500`, 1)
			case "operation drift":
				nextOp = strings.Replace(op, `"id":"3001"`, `"id":"3999"`, 1)
			case "pending":
				op = strings.Replace(op, `"status":"DONE"`, `"status":"RUNNING"`, 1)
			case "stale proof":
				children[0].proof.validUntil = fixedClock()
			case "wrong proof":
				children[0].proof.operation = []byte(strings.Replace(string(child.proof.operation), `"targetId":"5001"`, `"targetId":"5999"`, 1))
			case "wrong parent":
				children[0].submission.target.NetworkID = "2999"
			}
			scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", op, nextOp)
			scriptResponseSequence(t, sdk, "compute_networks_describe_2001", network, nextNetwork, nextNetwork)
			if fault == "denied" {
				scriptResponse(t, sdk, "compute_networks_subnets_describe_5001", "SYNTHETIC_SECRET", 1)
			} else {
				scriptResponse(t, sdk, "compute_networks_subnets_describe_5001", subnet, 0)
			}
			if fault == "project drift" {
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
			}
			if fault == "expired" || fault == "clock reversal" {
				count := 0
				c.clock = func() time.Time {
					count++
					if count > 5 {
						if fault == "expired" {
							return fixedClock().Add(time.Hour)
						}
						return fixedClock().Add(-time.Second)
					}
					return fixedClock()
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := c.observeSubnetParent(ctx, parent, children, fixedClock().Add(30*time.Second))
			if fault == "none" || fault == "no child" {
				expected := fixedClock().Add(20 * time.Second)
				if fault == "no child" {
					expected = fixedClock().Add(30 * time.Second)
				}
				if err != nil || got.observedAt.IsZero() || len(got.operation) == 0 || len(got.network) == 0 || !got.validUntil.Equal(expected) || got.projectNumber != "123456789" {
					t.Fatal("missing verification", err)
				}
			} else if err == nil || !got.observedAt.IsZero() || !got.validUntil.IsZero() {
				t.Fatal("unsafe proof", err)
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("diagnostic leaked")
			}
			calls := commandLog(t, sdk)
			if (fault == "stale proof" || fault == "wrong proof" || fault == "wrong parent" || fault == "canceled") && len(calls) > 0 {
				t.Fatal("invalid input dispatched")
			}
			parentReads, childReads := 0, 0
			for _, call := range calls {
				if strings.Contains(call, "networks describe") {
					parentReads++
					if !strings.Contains(call, "networks describe 2001 ") {
						t.Fatal("named parent")
					}
				}
				if strings.Contains(call, "subnets describe") {
					childReads++
					if !strings.Contains(call, "subnets describe 5001 ") || !strings.Contains(call, "--region=us-central1") {
						t.Fatal("named or wrong-region child")
					}
				}
				if strings.Contains(call, "operations list") || strings.Contains(call, " create ") || strings.Contains(call, " delete ") {
					t.Fatal("search or mutation")
				}
			}
			if fault == "none" && (parentReads != 3 || childReads != 2) {
				t.Fatal("missing brackets")
			}
			if fault == "no child" && (parentReads != 3 || childReads != 0) {
				t.Fatal("wrong initial parent verification")
			}
		})
	}
}
