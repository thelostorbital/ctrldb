// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSubnetRouteBaselineBracketsOriginalParent(t *testing.T) {
	for _, fault := range []string{"none", "reordered", "parent drift", "route drift", "denied", "expired", "clock reversal", "canceled", "invalid target", "project drift"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			c.evidenceTTL = 30 * time.Second
			c.reuseIdentities()
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			s, _, _, parent := submittedSubnetFixture(t)
			_, prior, _ := subnetRouteDeltaFixture(t, true)
			routes := string(routeDeltaJSON(t, prior))
			afterRoutes, afterParent := routes, parent
			switch fault {
			case "reordered":
				prior[0], prior[1] = prior[1], prior[0]
				afterRoutes = string(routeDeltaJSON(t, prior))
			case "parent drift":
				afterParent = strings.Replace(parent, `"id":"2001"`, `"id":"2999"`, 1)
			case "route drift":
				afterRoutes = strings.Replace(routes, `"id":"7002"`, `"id":"7999"`, 1)
			case "invalid target":
				s.target.NetworkID = ""
			case "expired", "clock reversal":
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
			scriptResponseSequence(t, sdk, "compute_networks_describe_2001", parent, parent, afterParent)
			if fault == "denied" {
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
			got, err := c.observeSubnetRouteBaseline(ctx, s.target)
			if fault == "none" || fault == "reordered" {
				s.dispatchedAt = fixedClock().Add(time.Second)
				if err != nil || !got.validFor(s) || !got.validUntil.Equal(fixedClock().Add(30*time.Second)) {
					t.Fatal("missing baseline", err)
				}
				changed := s
				changed.target.RequestID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
				if got.validFor(changed) {
					t.Fatal("cross-request baseline")
				}
				s.dispatchedAt = got.validUntil
				if got.validFor(s) {
					t.Fatal("expired baseline")
				}
			} else if err == nil || !got.observedAt.IsZero() || len(got.routes) > 0 {
				t.Fatal("unsafe baseline")
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("diagnostic leaked")
			}
			calls := commandLog(t, sdk)
			if (fault == "canceled" || fault == "invalid target") && len(calls) != 0 {
				t.Fatal("invalid request dispatched")
			}
			parents, routeReads := 0, 0
			for _, call := range calls {
				if strings.Contains(call, "networks describe") {
					parents++
					if !strings.Contains(call, "networks describe 2001 ") {
						t.Fatal("named fallback")
					}
				}
				if strings.Contains(call, "routes list") {
					routeReads++
					if !strings.Contains(call, "--filter=network=https://www.googleapis.com/compute/v1/projects/example-project/global/networks/ctrldb-example-network") {
						t.Fatal("wrong filter")
					}
				}
				if strings.Contains(call, " create ") || strings.Contains(call, " delete ") {
					t.Fatal("mutation")
				}
			}
			if (fault == "none" || fault == "reordered") && (parents != 3 || routeReads != 2) {
				t.Fatal("missing brackets")
			}
		})
	}
}
