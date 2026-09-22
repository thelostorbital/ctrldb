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

func submittedNetworkFixture(t *testing.T) (networkSubmission, string, string) {
	t.Helper()
	target, op, start, end := networkSubmissionFixture(t, "DONE")
	s, err := parseNetworkSubmission(op, target, start, end)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"id": "2001", "name": "ctrldb-example-network", "selfLink": "https://www.googleapis.com/compute/v1/projects/example-project/global/networks/ctrldb-example-network", "creationTimestamp": end.Add(-time.Second), "autoCreateSubnetworks": false, "routingConfig": map[string]string{"routingMode": "REGIONAL"}, "mtu": 1460})
	if err != nil {
		t.Fatal(err)
	}
	return s, string(op), string(raw)
}
func TestSubmittedNetworkReadbackBindsOriginalIdentity(t *testing.T) {
	for _, fault := range []string{"none", "zero", "changed submission", "replacement", "subnet", "peering", "firewall", "pending", "operation drift", "network drift", "denied", "project drift", "expired", "canceled", "route replacement", "route missing", "route foreign", "route denied", "final network replacement"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			c.evidenceTTL = 30 * time.Second
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			s, op, network := submittedNetworkFixture(t)
			afterOp, afterNetwork := op, network
			routes := strings.ReplaceAll(networkRoutesFixture(), "ctrldb-test-vpc", s.networkName)
			routes = strings.ReplaceAll(routes, fixedClock().Format(time.RFC3339Nano), s.receivedAt.Add(-time.Second).Format(time.RFC3339Nano))
			afterRoutes, finalNetwork := routes, network
			switch fault {
			case "route replacement":
				afterRoutes = strings.Replace(routes, `"id":"3001"`, `"id":"3999"`, 1)
			case "route missing":
				routes = "[]"
			case "route foreign":
				routes = strings.Replace(routes, s.networkName, "foreign-network", 1)
			case "final network replacement":
				finalNetwork = strings.Replace(network, `"id":"2001"`, `"id":"2999"`, 1)
			case "zero":
				s = networkSubmission{}
			case "changed submission":
				s.networkID = "2999"
			case "replacement":
				network = strings.Replace(network, `"id":"2001"`, `"id":"2999"`, 1)
			case "subnet":
				network = strings.Replace(network, `"id":`, `"subnetworks":["foreign"],"id":`, 1)
			case "peering":
				network = strings.Replace(network, `"id":`, `"peerings":[{"name":"foreign"}],"id":`, 1)
			case "firewall":
				network = strings.Replace(network, `"id":`, `"firewallPolicy":"foreign","id":`, 1)
			case "pending":
				op = strings.Replace(op, `"status":"DONE"`, `"status":"RUNNING"`, 1)
			case "operation drift":
				afterOp = strings.Replace(op, `"id":"3001"`, `"id":"3999"`, 1)
			case "network drift":
				afterNetwork = strings.Replace(network, `"mtu":1460`, `"mtu":1500`, 1)
			case "expired":
				count := 0
				c.clock = func() time.Time {
					count++
					if count > 5 {
						return fixedClock().Add(time.Hour)
					}
					return fixedClock()
				}
			}
			scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", op, afterOp)
			if fault == "denied" {
				scriptResponse(t, sdk, "compute_networks_describe_2001", "SYNTHETIC_SECRET", 1)
			} else {
				scriptResponseSequence(t, sdk, "compute_networks_describe_2001", network, afterNetwork, finalNetwork)
			}
			if fault == "route denied" {
				scriptResponse(t, sdk, "compute_routes_list", "SYNTHETIC_SECRET", 1)
			} else {
				scriptResponseSequence(t, sdk, "compute_routes_list", routes, afterRoutes)
			}
			if fault == "project drift" {
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := c.observeSubmittedNetwork(ctx, s)
			if fault == "none" {
				if err != nil || got.observedAt.IsZero() || len(got.operation) == 0 || len(got.network) == 0 || len(got.routes) != 1 || got.routes[0].IncarnationID != "3001" || got.projectNumber != "123456789" || !got.validUntil.Equal(fixedClock().Add(30*time.Second)) {
					t.Fatal("original readback missing", err)
				}
			} else if err == nil || !got.observedAt.IsZero() || !got.validUntil.IsZero() {
				t.Fatal("unsafe completion", fault)
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider diagnostic leaked")
			}
			if (fault == "replacement" || fault == "subnet" || fault == "peering" || fault == "firewall" || fault == "network drift" || fault == "operation drift") && len(got.operation) == 0 {
				t.Fatal("completed operation evidence lost")
			}
			if (fault == "route replacement" || fault == "final network replacement") && (len(got.routes) != 1 || got.routes[0].IncarnationID != "3001") {
				t.Fatal("original route evidence lost or replaced")
			}
			calls := commandLog(t, sdk)
			if (fault == "zero" || fault == "changed submission" || fault == "canceled") && len(calls) != 0 {
				t.Fatal("invalid submission dispatched", calls)
			}
			routeReads, networkReads := 0, 0
			for _, call := range calls {
				if strings.Contains(call, "routes list") {
					routeReads++
					if !strings.Contains(call, "--filter=network=https://www.googleapis.com/compute/v1/projects/example-project/global/networks/ctrldb-example-network") || strings.Contains(call, "--limit") {
						t.Fatal("unscoped or truncated routes", call)
					}
				}
				if strings.Contains(call, "networks describe") {
					networkReads++
				}
				if strings.Contains(call, "networks describe") && !strings.Contains(call, "networks describe 2001 ") {
					t.Fatal("name fallback", call)
				}
				if strings.Contains(call, "operations describe") && !strings.Contains(call, "--global") {
					t.Fatal("operation scope missing", call)
				}
				if strings.Contains(call, "operations list") || strings.Contains(call, " create ") || strings.Contains(call, " delete ") {
					t.Fatal("search or mutation", call)
				}
			}
			if fault == "none" && (routeReads != 2 || networkReads != 3) {
				t.Fatal("route inventories not bracketed by original network reads", calls)
			}
		})
	}
}
func TestSubmittedNetworkBodyRejectsAmbiguousState(t *testing.T) {
	s, op, raw := submittedNetworkFixture(t)
	var wire networkSubmissionWire
	if json.Unmarshal([]byte(op), &wire) != nil {
		t.Fatal("fixture")
	}
	if _, err := matchSubmittedNetwork([]byte(raw), s, wire); err != nil {
		t.Fatal(err)
	}
	omitted := strings.Replace(raw, `"mtu":1460,`, "", 1)
	if _, err := matchSubmittedNetwork([]byte(omitted), s, wire); err != nil {
		t.Fatal("documented default MTU rejected", err)
	}
	for _, bad := range []string{
		strings.Replace(raw, `"mtu":1460`, `"mtu":null`, 1),
		strings.Replace(raw, `"autoCreateSubnetworks":false`, `"autoCreateSubnetworks":true`, 1),
		strings.Replace(raw, `"autoCreateSubnetworks":false,`, "", 1),
		strings.Replace(raw, `"routingMode":"REGIONAL"`, `"routingMode":"GLOBAL"`, 1),
		strings.Replace(raw, `"id":`, `"ID":`, 1),
		strings.Replace(raw, `"id":"2001"`, `"id":"2001","id":"2001"`, 1),
		strings.Replace(raw, `"id":`, `"unknown":true,"id":`, 1), raw + "{}",
	} {
		if _, err := matchSubmittedNetwork([]byte(bad), s, wire); err == nil {
			t.Fatal("ambiguous network state accepted", bad)
		}
	}
}

func TestSubmittedNetworkCreationCanPrecedeOperationTimestamp(t *testing.T) {
	s, op, raw := submittedNetworkFixture(t)
	var wire networkSubmissionWire
	if json.Unmarshal([]byte(op), &wire) != nil {
		t.Fatal("fixture")
	}
	wire.InsertTime = s.dispatchedAt.Add(time.Second)
	var network map[string]any
	if json.Unmarshal([]byte(raw), &network) != nil {
		t.Fatal("fixture")
	}
	for _, created := range []time.Time{s.dispatchedAt.Add(500 * time.Millisecond), s.dispatchedAt.Add(-time.Nanosecond), wire.EndTime.Add(time.Nanosecond)} {
		network["creationTimestamp"] = created
		data, _ := json.Marshal(network)
		_, err := matchSubmittedNetwork(data, s, wire)
		want := !created.Before(s.dispatchedAt) && !created.After(wire.EndTime)
		if (err == nil) != want {
			t.Fatal("dispatch creation window", created, err)
		}
	}
}
