// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGoogleSubmittedSubnetParentBrackets(t *testing.T) {
	for _, fault := range []string{"none", "late parent", "late denied", "late cancel", "late project", "late operation", "late route", "late route denied", "late route cancel", "late route null priority", "late route wrong case", "expired"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			c.evidenceTTL = 30 * time.Second
			c.reuseIdentities()
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			s, op, subnet, parent := submittedSubnetFixture(t)
			_, prior, added := subnetRouteDeltaFixture(t, true)
			baseline := submittedSubnetRouteBaseline{targetDigest: subnetRouteTargetDigest(s.target), parent: []byte(parent), routes: routeDeltaJSON(t, prior), projectNumber: "123456789", observedAt: s.dispatchedAt.Add(-time.Second), validUntil: s.dispatchedAt.Add(time.Second)}
			baseline.parent, _ = matchSubnetParent(baseline.parent, s.target, baseline.observedAt)
			routes := string(routeDeltaJSON(t, append(prior, added)))
			afterRoutes := routes
			if fault == "late route" {
				afterRoutes = strings.Replace(routes, `"id":"7003"`, `"id":"7999"`, 1)
			}
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", s.target.Account), identityProjectFixture, 200)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			base, parents, subnets, operations, nativeRoutes := r.base, 0, 0, 0, 0
			var order []string
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && fault == "late project" && parents == 3 {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != "GET" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unsafe request")
				}
				raw, status, fields := "", 200, ""
				queryCount := 1
				if req.URL.Path == "/compute/v1/projects/example-project/global/routes" {
					queryCount = 3
				}
				if len(req.URL.Query()) != queryCount {
					t.Fatal("unexpected query")
				}
				switch req.URL.Path {
				case "/compute/v1/projects/example-project/global/routes":
					nativeRoutes++
					order = append(order, "routes")
					if req.URL.Query().Get("filter") != fictionalRouteFilter || req.URL.Query().Get("maxResults") != "500" {
						t.Fatal("wrong route scope")
					}
					rows := routes
					if nativeRoutes == 2 {
						rows = afterRoutes
						switch fault {
						case "late route denied":
							status = 403
						case "late route cancel":
							cancel()
						case "late route null priority":
							rows = strings.Replace(rows, `"priority":1000`, `"priority":null`, 1)
						case "late route wrong case":
							rows = strings.Replace(rows, `"priority":`, `"Priority":`, 1)
						}
					}
					raw, fields = `{"items":`+rows+`}`, googleSubnetRoutesProjection
					if status == 403 {
						raw = `{"error":{"message":"SYNTHETIC_SECRET"}}`
					}
				case "/compute/v1/projects/example-project/global/networks/2001":
					parents++
					order = append(order, "parent")
					raw, fields = parent, "id,name,selfLink,creationTimestamp"
					if parents == 3 {
						switch fault {
						case "late parent":
							raw = strings.Replace(raw, `"id":"2001"`, `"id":"2999"`, 1)
						case "late denied":
							raw, status = `{"error":{"message":"SYNTHETIC_SECRET"}}`, 403
						case "late cancel":
							cancel()
						case "expired":
							c.clock = func() time.Time { return fixedClock().Add(time.Hour) }
						}
					}
				case "/compute/v1/projects/example-project/regions/us-central1/subnetworks/5001":
					subnets++
					order = append(order, "subnet")
					raw, fields = subnet, googleOriginalSubnetFields
				case "/compute/v1/projects/example-project/regions/us-central1/operations/operation-example":
					operations++
					order = append(order, "operation")
					raw, fields = op, googleRegionalOperationFields
					if operations == 2 && fault == "late operation" {
						raw = strings.Replace(raw, `"id":"3001"`, `"id":"3999"`, 1)
					}
				default:
					t.Fatal("unexpected provider request", req.URL.Path)
				}
				if req.URL.Query().Get("fields") != fields {
					t.Fatal("wrong projection")
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c.googleIdentity = r
			got, err := c.observeSubmittedSubnet(ctx, s, baseline)
			if fault == "none" {
				if err != nil || !got.validUntil.Equal(fixedClock().Add(30*time.Second)) {
					t.Fatal("missing evidence", err)
				}
				wantOrder := []string{"operation", "parent", "subnet", "routes", "parent", "subnet", "routes", "parent", "operation"}
				if !reflect.DeepEqual(order, wantOrder) {
					t.Fatal("read brackets changed", order)
				}
				// Independent legacy observation must produce the entire same canonical record.
				legacy, legacySDK := testReadClient(t, "valid", 30*time.Second)
				legacy.evidenceTTL = 30 * time.Second
				if err := os.Mkdir(filepath.Join(legacySDK, "responses"), 0700); err != nil {
					t.Fatal(err)
				}
				scriptResponseSequence(t, legacySDK, "compute_operations_describe_operation-example", op, op)
				scriptResponseSequence(t, legacySDK, "compute_networks_describe_2001", parent, parent, parent)
				scriptResponseSequence(t, legacySDK, "compute_networks_subnets_describe_5001", subnet, subnet)
				scriptResponseSequence(t, legacySDK, "compute_routes_list", routes, routes)
				want, e := legacy.observeSubmittedSubnet(context.Background(), s, baseline)
				if e != nil || !reflect.DeepEqual(got, want) {
					t.Fatal("canonical readback changed", e)
				}
			} else if err == nil || !got.observedAt.IsZero() || !got.validUntil.IsZero() || len(got.operation) == 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("unsafe completion or original DONE lost", err)
			}
			wantParents := 3
			if strings.HasPrefix(fault, "late route") {
				wantParents = 2
			}
			if parents != wantParents || subnets != 2 {
				t.Fatal("fresh brackets missing", parents, subnets)
			}
			routeReads := 0
			for _, call := range commandLog(t, sdk) {
				if strings.Contains(call, "networks describe") || strings.Contains(call, "subnets describe") || strings.Contains(call, "operations describe") || strings.Contains(call, " create ") || strings.Contains(call, " delete ") {
					t.Fatal("legacy fallback or mutation")
				}
				if strings.Contains(call, "routes list") {
					routeReads++
				}
			}
			if routeReads != 0 || nativeRoutes != 2 {
				t.Fatal("route reads reused", routeReads)
			}
		})
	}
}
