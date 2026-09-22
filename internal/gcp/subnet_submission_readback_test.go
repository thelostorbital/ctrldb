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

func submittedSubnetFixture(t *testing.T) (subnetSubmission, string, string, string) {
	t.Helper()
	target, raw, start, end := subnetSubmissionFixture(t, "DONE")
	raw = []byte(strings.Replace(string(raw), `"targetId":"2001"`, `"targetId":"5001"`, 1))
	s, err := parseSubnetSubmission(raw, target, start, end)
	if err != nil {
		t.Fatal(err)
	}
	subnet, _ := json.Marshal(map[string]any{"id": "5001", "name": "ctrldb-example-subnet", "selfLink": "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/ctrldb-example-subnet", "region": "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1", "network": "https://www.googleapis.com/compute/v1/projects/example-project/global/networks/ctrldb-example-network", "creationTimestamp": start.Add(500 * time.Millisecond), "ipCidrRange": "10.40.0.0/24", "privateIpGoogleAccess": true, "purpose": "PRIVATE", "stackType": "IPV4_ONLY"})
	parent, _ := json.Marshal(map[string]any{"id": "2001", "name": "ctrldb-example-network", "selfLink": "https://www.googleapis.com/compute/v1/projects/example-project/global/networks/ctrldb-example-network", "creationTimestamp": start.Add(-time.Hour)})
	return s, string(raw), string(subnet), string(parent)
}
func TestSubmittedSubnetReadbackBindsOriginalParent(t *testing.T) {
	for _, fault := range []string{"none", "zero", "tampered", "parent replacement", "subnet replacement", "parent drift", "subnet drift", "operation drift", "pending", "denied", "expired", "canceled", "project drift", "route drift", "route denied", "stale baseline", "wrong baseline request"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			c.evidenceTTL = 30 * time.Second
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			s, op, subnet, parent := submittedSubnetFixture(t)
			afterOp, afterSubnet, afterParent := op, subnet, parent
			_, prior, added := subnetRouteDeltaFixture(t, true)
			baseline := submittedSubnetRouteBaseline{targetDigest: subnetRouteTargetDigest(s.target), parent: []byte(parent), routes: routeDeltaJSON(t, prior), projectNumber: "123456789", observedAt: s.dispatchedAt.Add(-time.Second), validUntil: s.dispatchedAt.Add(time.Second)}
			// Store the same canonical parent projection as the real observer.
			baseline.parent, _ = matchSubnetParent(baseline.parent, s.target, baseline.observedAt)
			routes := string(routeDeltaJSON(t, append(prior, added)))
			afterRoutes := routes
			switch fault {
			case "route drift":
				afterRoutes = strings.Replace(routes, `"id":"7003"`, `"id":"7999"`, 1)
			case "stale baseline":
				baseline.validUntil = s.dispatchedAt
			case "wrong baseline request":
				baseline.targetDigest = [32]byte{}
			case "zero":
				s = subnetSubmission{}
			case "tampered":
				s.subnetID = "5999"
			case "parent replacement":
				parent = strings.Replace(parent, `"id":"2001"`, `"id":"2999"`, 1)
			case "subnet replacement":
				subnet = strings.Replace(subnet, `"id":"5001"`, `"id":"5999"`, 1)
			case "parent drift":
				afterParent = strings.Replace(parent, `"id":"2001"`, `"id":"2999"`, 1)
			case "subnet drift":
				afterSubnet = strings.Replace(subnet, `"10.40.0.0/24"`, `"10.41.0.0/24"`, 1)
			case "operation drift":
				afterOp = strings.Replace(op, `"id":"3001"`, `"id":"3999"`, 1)
			case "pending":
				op = strings.Replace(op, `"status":"DONE"`, `"status":"RUNNING"`, 1)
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
			scriptResponseSequence(t, sdk, "compute_networks_describe_2001", parent, parent, afterParent)
			if fault == "denied" {
				scriptResponse(t, sdk, "compute_networks_subnets_describe_5001", "SYNTHETIC_SECRET", 1)
			} else {
				scriptResponseSequence(t, sdk, "compute_networks_subnets_describe_5001", subnet, afterSubnet)
			}
			if fault == "project drift" {
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
			}
			if fault == "route denied" {
				scriptResponse(t, sdk, "compute_routes_list", "SYNTHETIC_SECRET", 1)
			} else {
				scriptResponseSequence(t, sdk, "compute_routes_list", routes, afterRoutes)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := c.observeSubmittedSubnet(ctx, s, baseline)
			if fault == "none" {
				if err != nil || len(got.subnet) == 0 || len(got.parent) == 0 || got.route.IncarnationID != "7003" || got.projectNumber != "123456789" || !got.validUntil.Equal(fixedClock().Add(30*time.Second)) {
					t.Fatal("missing original attachment evidence", err)
				}
			} else if err == nil || !got.observedAt.IsZero() || !got.validUntil.IsZero() {
				t.Fatal("unsafe completion")
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("diagnostic leaked")
			}
			if (fault == "parent drift" || fault == "subnet drift" || fault == "operation drift") && len(got.operation) == 0 {
				t.Fatal("original completed operation lost")
			}
			calls := commandLog(t, sdk)
			if (fault == "zero" || fault == "tampered" || fault == "canceled" || fault == "stale baseline" || fault == "wrong baseline request") && len(calls) != 0 {
				t.Fatal("invalid input dispatched")
			}
			parents, subnets := 0, 0
			for _, call := range calls {
				if strings.Contains(call, "networks describe") {
					parents++
					if !strings.Contains(call, "networks describe 2001 ") {
						t.Fatal("named parent fallback")
					}
				}
				if strings.Contains(call, "subnets describe") {
					subnets++
					if !strings.Contains(call, "subnets describe 5001 ") || !strings.Contains(call, "--region=us-central1") {
						t.Fatal("wrong subnet selector")
					}
				}
				if strings.Contains(call, "operations describe") && (!strings.Contains(call, "--region=us-central1") || strings.Contains(call, "--global")) {
					t.Fatal("wrong operation scope")
				}
				if strings.Contains(call, "operations list") || strings.Contains(call, " create ") || strings.Contains(call, " delete ") {
					t.Fatal("search or mutation")
				}
			}
			if fault == "none" && (parents != 3 || subnets != 2) {
				t.Fatal("missing attachment brackets", calls)
			}
		})
	}
}
func TestSubmittedSubnetRefusesExpandedState(t *testing.T) {
	s, op, raw, _ := submittedSubnetFixture(t)
	var wire subnetSubmissionWire
	if json.Unmarshal([]byte(op), &wire) != nil {
		t.Fatal("fixture")
	}
	if _, err := matchSubmittedSubnet([]byte(raw), s, wire); err != nil {
		t.Fatal(err)
	}
	numeric := strings.Replace(raw, "/networks/ctrldb-example-network", "/networks/2001", 1)
	if _, err := matchSubmittedSubnet([]byte(numeric), s, wire); err != nil {
		t.Fatal("numeric parent refused", err)
	}
	for _, bad := range []string{
		strings.Replace(raw, `"privateIpGoogleAccess":true`, `"privateIpGoogleAccess":false`, 1),
		strings.Replace(raw, `"privateIpGoogleAccess":true`, `"privateIpGoogleAccess":null`, 1),
		strings.Replace(raw, `"id":`, `"secondaryIpRanges":[{"ipCidrRange":"10.42.0.0/24"}],"id":`, 1),
		strings.Replace(raw, `"id":`, `"allowSubnetCidrRoutesOverlap":true,"id":`, 1),
		strings.Replace(raw, `"id":`, `"logConfig":{"enable":true},"id":`, 1),
		strings.Replace(raw, `"id":`, `"enableFlowLogs":true,"id":`, 1),
		strings.Replace(raw, `"id":`, `"ipv6CidrRange":"fd00::/64","id":`, 1),
		strings.Replace(raw, `"IPV4_ONLY"`, `"IPV4_IPV6"`, 1),
		strings.Replace(raw, `"id":`, `"ID":`, 1),
		strings.Replace(raw, `"id":"5001"`, `"id":"5001","id":"5001"`, 1), raw + "{}",
	} {
		if _, err := matchSubmittedSubnet([]byte(bad), s, wire); err == nil {
			t.Fatal("expanded state accepted", bad)
		}
	}
}
