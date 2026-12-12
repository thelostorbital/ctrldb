// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleSubmittedSubnetOperationBrackets(t *testing.T) {
	for _, fault := range []string{"none", "first denied", "late id", "late target", "late name", "late region", "late denied", "late malformed", "late cancel", "late expiry", "subnet denied", "late subnet drift", "tampered"} {
		t.Run(fault, func(t *testing.T) {
			s, op, subnet, parent := submittedSubnetFixture(t)
			_, prior, added := subnetRouteDeltaFixture(t, true)
			baseline := submittedSubnetRouteBaseline{targetDigest: subnetRouteTargetDigest(s.target), parent: []byte(parent), routes: routeDeltaJSON(t, prior), projectNumber: "123456789", observedAt: s.dispatchedAt.Add(-time.Second), validUntil: s.dispatchedAt.Add(time.Second)}
			var err error
			baseline.parent, err = matchSubnetParent(baseline.parent, s.target, baseline.observedAt)
			if err != nil {
				t.Fatal(err)
			}
			routes := string(routeDeltaJSON(t, append(prior, added)))
			makeClient := func() (*ReadClient, string) {
				c, sdk := testReadClient(t, "valid", 30*time.Second)
				c.evidenceTTL = 30 * time.Second
				if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
					t.Fatal(err)
				}
				scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", op, op)
				scriptResponseSequence(t, sdk, "compute_networks_describe_2001", parent, parent, parent)
				scriptResponseSequence(t, sdk, "compute_networks_subnets_describe_5001", subnet, subnet)
				scriptResponseSequence(t, sdk, "compute_routes_list", routes, routes)
				return c, sdk
			}
			legacy, _ := makeClient()
			expected, err := legacy.observeSubmittedSubnet(context.Background(), s, baseline)
			if err != nil {
				t.Fatal("legacy reference", err)
			}
			c, sdk := makeClient()
			r, identities := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", s.target.Account), identityProjectFixture, 200)
			base, calls, subnetCalls := r.base, 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			now := fixedClock()
			c.clock = func() time.Time { return now }
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.URL.Path == "/compute/v1/projects/example-project/global/routes" {
					if req.Method != "GET" || req.URL.Query().Get("fields") != googleSubnetRoutesProjection || req.URL.Query().Get("filter") != fictionalRouteFilter {
						t.Fatal("wrong route request")
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+routes+`}`, 200), nil
				}
				if req.URL.Path == "/compute/v1/projects/example-project/global/networks/2001" {
					if req.Method != http.MethodGet || req.URL.Query().Get("fields") != "id,name,selfLink,creationTimestamp" {
						t.Fatal("wrong numeric parent request")
					}
					return inheritedRoleHTTPResponse(req, parent, 200), nil
				}
				if strings.Contains(req.URL.Path, "/subnetworks/") {
					subnetCalls++
					if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/subnetworks/5001" || req.URL.Query().Get("fields") != googleOriginalSubnetFields {
						t.Fatal("wrong numeric subnet request")
					}
					raw, status := subnet, 200
					if fault == "subnet denied" {
						status = 403
						raw = `{"error":{"message":"SYNTHETIC_SECRET"}}`
					}
					if fault == "late subnet drift" && subnetCalls == 2 {
						raw = strings.Replace(raw, `"id":"5001"`, `"id":"5999"`, 1)
					}
					return inheritedRoleHTTPResponse(req, raw, status), nil
				}
				calls++
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/operations/operation-example" || req.URL.Query().Get("fields") != googleRegionalOperationFields {
					t.Fatal("wrong original regional operation request")
				}
				raw, status := op, 200
				if calls == 1 && fault == "first denied" {
					status = 403
				}
				if calls == 2 {
					switch fault {
					case "late id":
						raw = strings.Replace(raw, `"id":"3001"`, `"id":"3999"`, 1)
					case "late target":
						raw = strings.Replace(raw, `"targetId":"5001"`, `"targetId":"5999"`, 1)
					case "late name":
						raw = strings.ReplaceAll(raw, "operation-example", "operation-foreign")
					case "late region":
						raw = strings.ReplaceAll(raw, "us-central1", "us-east1")
					case "late denied":
						status = 403
					case "late malformed":
						raw = "{"
					case "late cancel":
						cancel()
					case "late expiry":
						now = now.Add(c.evidenceTTL)
					}
				}
				if status != 200 {
					raw = `{"error":{"message":"SYNTHETIC_SECRET"}}`
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			if fault == "tampered" {
				s.operationName = "operation-foreign"
			}
			got, err := c.observeSubmittedSubnet(ctx, s, baseline)
			if fault == "none" {
				if err != nil || !bytes.Equal(got.operation, expected.operation) || !bytes.Equal(got.subnet, expected.subnet) || !bytes.Equal(got.parent, expected.parent) || got.route != expected.route || got.projectNumber != expected.projectNumber || !got.observedAt.Equal(expected.observedAt) || !got.validUntil.Equal(expected.validUntil) {
					t.Fatal("canonical readback changed", err)
				}
			} else {
				if err == nil || !got.observedAt.IsZero() || !got.validUntil.IsZero() || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
					t.Fatal("unsafe readback", err)
				}
				if fault != "first denied" && fault != "tampered" && !bytes.Equal(got.operation, expected.operation) {
					t.Fatal("original completed evidence lost")
				}
			}
			want := 2
			if fault == "first denied" || fault == "subnet denied" || fault == "late subnet drift" {
				want = 1
			}
			if fault == "tampered" {
				want = 0
			}
			if calls != want {
				t.Fatal("operation cache/retry", calls)
			}
			wantSubnets := 2
			if fault == "first denied" || fault == "tampered" {
				wantSubnets = 0
			}
			if fault == "subnet denied" {
				wantSubnets = 1
			}
			if subnetCalls != wantSubnets {
				t.Fatal("subnet observations reused", subnetCalls)
			}
			log := strings.Join(commandLog(t, sdk), "\n")
			if strings.Contains(log, "routes list") || strings.Contains(log, "networks describe") || strings.Contains(log, "operations describe") || strings.Contains(log, "subnets describe") || strings.Contains(log, " create ") || strings.Contains(log, " delete ") {
				t.Fatal("fallback or mutation")
			}
			if fault == "tampered" && (log != "" || *identities != [3]int{}) {
				t.Fatal("tampered submission dispatched")
			}
		})
	}
}
