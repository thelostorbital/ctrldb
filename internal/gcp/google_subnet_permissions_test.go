// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGoogleSubnetPermissionsConnected(t *testing.T) {
	fastGoogleContextQuota(t)
	for _, fault := range []string{"none", "denied", "unknown", "second matrix drift", "tuple", "missing boundary", "duplicate", "quota", "unavailable", "expired", "clock reversed", "canceled", "deadline", "identity", "final identity", "invalid", "parent denied", "parent unknown", "row ordering", "wrong region", "second parent failure"} {
		t.Run(fault, func(t *testing.T) {
			now := fixedClock()
			target, expected := subnetPermissionsFixture(t)
			common := commandContext{account: target.Account, project: target.Project, projectNumber: "123456789", region: target.Region}
			user := strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account)
			if fault == "identity" {
				user = `{"email":"foreign@example.com","verified_email":true}`
			}
			r, counts := identityReaderFixture(t, user, identityProjectFixture, 200)
			c, _ := googleSnapshotClientFixture(t, r)
			c.clock = func() time.Time { return now }
			c.evidenceTTL = time.Minute
			base := r.base
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			quotaRefused := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					if fault == "final identity" && calls == 4 && req.URL.Host == "cloudresourcemanager.googleapis.com" {
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"))), Request: req}, nil
					}
					return base.RoundTrip(req)
				}
				if fault == "quota" && !quotaRefused {
					// Another client in the project used the shared per-minute quota.
					quotaRefused = true
					return &http.Response{StatusCode: 429, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":{"code":429,"message":"quota"}}`)), Request: req}, nil
				}
				calls++
				if calls > 4 {
					t.Fatal("unexpected retry")
				}
				p := subnetPermissionProbe(target, calls%2 == 0)
				var input struct {
					Tuple googleContextIAMTuple `json:"accessTuple"`
				}
				if json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Principal != p.Principal || input.Tuple.Resource != p.FullResourceName || input.Tuple.Permission != p.Permission || input.Tuple.Context.Resource.Name != p.ResourceName || input.Tuple.Context.Resource.Service != "compute" || input.Tuple.Context.Resource.Type != p.ResourceType || req.Header.Get("X-Goog-User-Project") != target.Project || req.Header.Get("Authorization") != "Bearer fictional-access" {
					t.Fatal("changed insertion context or credentials")
				}
				overall, allow, deny, pab := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"
				if fault == "denied" {
					overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
				}
				if fault == "unknown" {
					overall, pab = "UNKNOWN_INFO", "PAB_ACCESS_STATE_UNKNOWN_INFO"
				}
				if fault == "second matrix drift" && calls == 4 {
					pab = "PAB_ACCESS_STATE_NOT_ENFORCED"
				}
				if fault == "parent denied" && calls%2 == 0 {
					overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
				}
				if fault == "parent unknown" && calls%2 == 0 {
					overall, pab = "UNKNOWN_INFO", "PAB_ACCESS_STATE_UNKNOWN_INFO"
				}
				if fault == "row ordering" {
					p = subnetPermissionProbe(target, calls%2 != 0)
				}
				raw := googleContextProvider(t, sdkIAMContextTarget{Probe: p}, overall, allow, deny, pab)
				status := 200
				if fault == "second parent failure" && calls == 4 {
					status = 503
				}
				switch fault {
				case "tuple":
					raw = strings.ReplaceAll(raw, `compute.networks"`, `compute.googleapis.com/Network"`)
				case "missing boundary":
					raw = strings.ReplaceAll(raw, `"principalAccessBoundaryAccessState":"PAB_ACCESS_STATE_ALLOWED"`, ``)
				case "duplicate":
					raw = strings.Replace(raw, `"overallAccessState":`, `"overallAccessState":"CAN_ACCESS","overallAccessState":`, 1)
				case "unavailable":
					status = 503
				case "expired":
					now = now.Add(time.Hour)
				case "clock reversed":
					now = now.Add(-time.Second)
				case "canceled":
					cancel()
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			c.googleIdentity = r
			if fault == "deadline" {
				c.commandTimeout = 10 * time.Millisecond
			}
			input := target
			if fault == "invalid" {
				input.NetworkID = "named-parent"
			}
			if fault == "wrong region" {
				common.region = "us-east1"
			}
			got, err := c.readSubnetPermissions(ctx, common, input, fixedClock().Add(time.Minute))
			if fault == "none" || fault == "quota" || fault == "denied" || fault == "unknown" || fault == "parent denied" || fault == "parent unknown" {
				if err != nil || calls != 4 || counts[1] != 3 || counts[2] != 3 {
					t.Fatal("lost matrix or credential bracket", err, calls, *counts)
				}
				var want subnetPermissionsWire
				if json.Unmarshal([]byte(expected), &want) != nil {
					t.Fatal("fixture")
				}
				if fault != "none" && fault != "quota" {
					rows := []*diskLabelIAMWire{&want.Create, &want.Parent}
					if strings.HasPrefix(fault, "parent ") {
						rows = []*diskLabelIAMWire{&want.Parent}
					}
					for _, row := range rows {
						if strings.HasSuffix(fault, "denied") {
							row.Decision.Overall = "CANNOT_ACCESS"
							row.Decision.Allow = "ALLOW_ACCESS_STATE_NOT_GRANTED"
						} else {
							row.Decision.Overall = "UNKNOWN_INFO"
							row.Decision.Boundary = "PAB_ACCESS_STATE_UNKNOWN_INFO"
						}
					}
				}
				if got != want {
					t.Fatal("canonical matrix changed")
				}
			} else if err == nil || got != (subnetPermissionsWire{}) {
				t.Fatal("partial or unsafe matrix accepted")
			}

			if (fault == "identity" || fault == "invalid" || fault == "wrong region") && calls != 0 {
				t.Fatal("invalid target reached IAM")
			}
			if fault == "quota" && !quotaRefused {
				t.Fatal("quota refusal not exercised")
			}
			if (fault == "unavailable") && calls != 1 {
				t.Fatal("retried failed observation")
			}
		})
	}
}

func TestGoogleSubnetPermissionsHoldCredentialSnapshot(t *testing.T) {
	fastGoogleContextQuota(t)
	target, _ := subnetPermissionsFixture(t)
	user := strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account)
	r, counts := identityReaderFixture(t, user, identityProjectFixture, 200)
	base := r.base
	calls := 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "policytroubleshooter.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if calls > 2 {
			t.Fatal("unexpected request")
		}
		if calls == 1 {
			if err := os.WriteFile(r.filename, []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
		}
		probe := subnetPermissionProbe(target, calls == 2)
		raw := googleContextProvider(t, sdkIAMContextTarget{Probe: probe}, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	raw, err := r.subnetPermissions(context.Background(), target, "123456789")
	if err != nil || calls != 2 || counts[1] != 1 || counts[2] != 1 {
		t.Fatal("matrix credentials reloaded", err, calls, *counts)
	}
	if _, err := parseSubnetPermissions(raw, target); err != nil {
		t.Fatal(err)
	}
	if _, err := r.subnetPermissions(context.Background(), target, "123456789"); err == nil || calls != 2 {
		t.Fatal("later matrix failed to revalidate credentials")
	}
}

func TestGoogleSubnetPreparationBracketsAndBinds(t *testing.T) {
	for _, fault := range []string{"none", "parent drift", "route drift", "inventory drift", "collision", "unknown permission", "provider failure", "expired", "clock reversal", "canceled", "invalid deadline", "invalid target", "project drift", "inventory denied", "inventory cancel", "no secondary"} {
		t.Run(fault, func(t *testing.T) {
			// Independent fictional operations must not share quota history.
			// Keep the production window/limit and deadline unchanged.
			priorPacer := sharedTroubleshooterPacer
			sharedTroubleshooterPacer = &troubleshooterPacer{window: troubleshooterWindow, limit: troubleshooterWindowLimit}
			t.Cleanup(func() { sharedTroubleshooterPacer = priorPacer })
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			c.evidenceTTL = 30 * time.Second
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			s, _, _, parent := submittedSubnetFixture(t)
			_, prior, _ := subnetRouteDeltaFixture(t, true)
			routes := string(routeDeltaJSON(t, prior))
			afterParent, afterRoutes := parent, routes
			if fault == "parent drift" {
				afterParent = strings.Replace(parent, `"id":"2001"`, `"id":"2999"`, 1)
			}
			if fault == "route drift" {
				afterRoutes = strings.Replace(routes, `"id":"7002"`, `"id":"7999"`, 1)
			}
			scriptResponseSequence(t, sdk, "compute_networks_describe_2001", parent, parent, parent, afterParent, afterParent, afterParent)
			scriptResponseSequence(t, sdk, "compute_routes_list", routes, routes, afterRoutes, afterRoutes)
			inventory := `[{"name":"other","region":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/other","ipCidrRange":"10.41.0.0/24","secondaryIpRanges":[{"ipCidrRange":"10.42.0.0/24"}]}]`
			changed := `[{"name":"other","region":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/other","ipCidrRange":"10.41.0.0/24"}]`
			if fault == "no secondary" {
				inventory = changed
			}
			afterInventory := inventory
			if fault == "inventory drift" {
				afterInventory = changed
			}
			if fault == "collision" {
				inventory = strings.ReplaceAll(changed, "other", "ctrldb-example-subnet")
			}
			scriptResponseSequence(t, sdk, "compute_networks_subnets_list", inventory, afterInventory)
			_, permission := subnetPermissionsFixture(t)
			if fault == "unknown permission" {
				permission = strings.ReplaceAll(permission, `"overall":"CAN_ACCESS"`, `"overall":"UNKNOWN_INFO"`)
				permission = strings.ReplaceAll(permission, "PAB_ACCESS_STATE_ALLOWED", "PAB_ACCESS_STATE_UNKNOWN_INFO")
			}
			python := filepath.Join(t.TempDir(), "python")
			program := "#!/bin/sh\nprintf '%s' '" + permission + "'\n"
			if fault == "provider failure" {
				program = "#!/bin/sh\nprintf SYNTHETIC_SECRET >&2\nexit 1\n"
			}
			if err := os.WriteFile(python, []byte(program), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
			scriptResponse(t, sdk, "info", string(info), 0)
			if fault == "project drift" {
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
			}
			if fault == "expired" || fault == "clock reversal" {
				count := 0
				c.clock = func() time.Time {
					count++
					if count > 15 {
						if fault == "expired" {
							return fixedClock().Add(time.Hour)
						}
						return fixedClock().Add(-time.Second)
					}
					return fixedClock()
				}
			}
			until := fixedClock().Add(20 * time.Second)
			if fault == "invalid deadline" {
				until = fixedClock().Add(time.Hour)
			}
			if fault == "invalid target" {
				s.target.NetworkID = "named-parent"
			}
			var expected subnetPreparation
			if fault == "none" || fault == "no secondary" {
				var err error
				expected, err = c.observeSubnetPreparation(context.Background(), s.target, until)
				if err != nil {
					t.Fatal("emulated preparation baseline", err, commandLog(t, sdk))
				}
				// Both comparisons consume their own complete six-parent/four-route sequence.
				scriptResponseSequence(t, sdk, "compute_networks_describe_2001", parent, parent, parent, parent, parent, parent, parent, parent, parent, parent, parent, parent)
				scriptResponseSequence(t, sdk, "compute_routes_list", routes, routes, routes, routes, routes, routes, routes, routes)
				scriptResponseSequence(t, sdk, "compute_networks_subnets_list", inventory, inventory, inventory, inventory)
			}
			permissionTarget, _ := subnetPermissionsFixture(t)
			user := strings.ReplaceAll(identityUserFixture, "operator@example.com", permissionTarget.Account)
			reader, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			base := reader.base
			iamCalls, projectCalls, inventoryCalls, parentCalls, routeCalls := 0, 0, 0, 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				response := func(raw string, status int) (*http.Response, error) {
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
				}
				if req.URL.Host == "compute.googleapis.com" {
					if req.URL.Path == "/compute/v1/projects/example-project/global/networks/2001" {
						parentCalls++
						if req.Method != "GET" || req.URL.Query().Get("fields") != submittedSubnetParentFields || parentCalls > 6 {
							t.Fatal("unbound parent read")
						}
						raw := parent
						if parentCalls >= 4 {
							raw = afterParent
						}
						return response(raw, 200)
					}
					if req.URL.Path == "/compute/v1/projects/example-project/global/routes" {
						routeCalls++
						if req.Method != "GET" || req.URL.Query().Get("fields") != googleSubnetRoutesProjection || req.URL.Query().Get("filter") != fictionalRouteFilter || routeCalls > 4 {
							t.Fatal("unbound route inventory")
						}
						raw := routes
						if routeCalls >= 3 {
							raw = afterRoutes
						}
						return response(`{"items":`+raw+`}`, 200)
					}
					inventoryCalls++
					if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/aggregated/subnetworks" || req.URL.Query().Get("fields") != googleSubnetsProjection || req.URL.Query().Has("filter") || inventoryCalls > 2 {
						t.Fatal("unbound or repeated inventory")
					}
					rows := inventory
					if inventoryCalls == 2 {
						rows = afterInventory
						if fault == "inventory denied" {
							return response(`{"error":{"message":"SYNTHETIC_SECRET"}}`, 403)
						}
						if fault == "inventory cancel" {
							cancel()
						}
					}
					rows = strings.ReplaceAll(rows, `"region":"projects/`, `"region":"https://www.googleapis.com/compute/v1/projects/`)
					return response(`{"items":{"regions/us-central1":{"subnetworks":`+rows+`}}}`, 200)
				}
				if req.URL.Host == "policytroubleshooter.googleapis.com" {
					iamCalls++
					if iamCalls > 4 {
						t.Fatal("unexpected replay")
					}
					if fault == "provider failure" {
						return response(`{"error":{"message":"SYNTHETIC_SECRET"}}`, 503)
					}
					var wire subnetPermissionsWire
					if json.Unmarshal([]byte(permission), &wire) != nil {
						t.Fatal("fixture")
					}
					row := wire.Create
					if iamCalls%2 == 0 {
						row = wire.Parent
					}
					probe := subnetPermissionProbe(permissionTarget, iamCalls%2 == 0)
					return response(googleContextProvider(t, sdkIAMContextTarget{Probe: probe}, row.Decision.Overall, row.Decision.Allow, row.Decision.Deny, row.Decision.Boundary), 200)
				}
				if req.URL.Host == "cloudresourcemanager.googleapis.com" {
					projectCalls++
					if fault == "project drift" && projectCalls > 2 {
						return response(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200)
					}
				}
				return base.RoundTrip(req)
			})
			c.googleIdentity = reader
			c.reuseIdentities()
			before := len(commandLog(t, sdk))
			if fault == "canceled" {
				cancel()
			}
			got, err := c.observeSubnetPreparation(ctx, s.target, until)
			if fault == "none" || fault == "no secondary" {
				if err != nil || !got.validFor(s.target, fixedClock()) || !got.baseline.validUntil.Equal(until) || !reflect.DeepEqual(got, expected) || iamCalls != 4 || inventoryCalls != 2 {
					t.Fatal("missing preparation", err)
				}
				if got.validFor(s.target, until) || got.validFor(s.target, fixedClock().Add(-time.Second)) {
					t.Fatal("invalid time accepted")
				}
				changed := s.target
				changed.RequestID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
				if got.validFor(changed, fixedClock()) {
					t.Fatal("cross-request evidence")
				}
				changed = s.target
				changed.NetworkID = "2999"
				if got.validFor(changed, fixedClock()) {
					t.Fatal("cross-parent evidence")
				}
			} else if err == nil || len(got.inventory) > 0 || !got.baseline.observedAt.IsZero() || got.permissions.granted() {
				t.Fatal("partial preparation admitted", err)
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("diagnostic leaked")
			}
			calls := commandLog(t, sdk)[before:]
			if (fault == "canceled" || fault == "invalid deadline" || fault == "invalid target") && len(calls) > 0 {
				t.Fatal("invalid input dispatched")
			}
			inventories, parents := 0, 0
			for _, call := range calls {
				if strings.Contains(call, "networks subnets list") {
					inventories++
					if strings.Contains(call, "--filter") || strings.Contains(call, "--limit") || strings.Contains(call, "--regions") {
						t.Fatal("incomplete inventory")
					}
				}
				if strings.Contains(call, "networks describe") {
					parents++
				}
				if strings.Contains(call, "routes list") || strings.Contains(call, " create ") || strings.Contains(call, " delete ") {
					t.Fatal("mutation or legacy route fallback")
				}
			}
			if (fault == "inventory drift" || fault == "inventory denied" || fault == "inventory cancel") && inventoryCalls != 2 {
				t.Fatal("late inventory fault not exercised", inventoryCalls)
			}
			if (fault == "canceled" || fault == "invalid deadline" || fault == "invalid target") && (iamCalls != 0 || projectCalls != 0 || inventoryCalls != 0 || parentCalls != 0 || routeCalls != 0) {
				t.Fatal("invalid input dispatched native request")
			}
			if inventories != 0 || parents != 0 {
				t.Fatal("legacy inventory fallback")
			}
			if (fault == "none" || fault == "no secondary") && (inventoryCalls != 2 || parentCalls != 6 || routeCalls != 4) {
				t.Fatal("missing brackets", inventories, parents)
			}
		})
	}
}
