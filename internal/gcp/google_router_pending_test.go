// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleRouterPendingPreparationAbsence(t *testing.T) {
	for _, fault := range []string{"none", "router occupied", "router malformed", "router denied", "operation occupied", "done returned", "empty item", "denied", "late denied", "malformed", "project drift", "cancel", "expired"} {
		t.Run(fault, func(t *testing.T) {
			r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			c.reuseIdentities()
			router, status := "[]", 0
			switch fault {
			case "router occupied":
				router = `[{"id":"99"}]`
			case "router malformed":
				router = `null`
			case "router denied":
				status = 1
			}
			scriptResponse(t, sdk, "compute_routers_list", router, status)
			scriptResponse(t, sdk, "compute_operations_list", "SYNTHETIC_SECRET", 23)
			base, calls, routerCalls := r.base, 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "expired" {
				var stop context.CancelFunc
				ctx, stop = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer stop()
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && fault == "project drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if strings.HasSuffix(req.URL.Path, "/routers") {
					routerCalls++
					if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/routers" || req.URL.Query().Get("filter") != `name eq ".*\bexample\-router\b.*"` || req.URL.Query().Get("fields") != googleNamedRoutersProjection {
						t.Fatal("unsafe router absence request")
					}
					httpStatus := 200
					if status != 0 {
						httpStatus = 403
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+router+`}`, httpStatus), nil
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/operations" || req.URL.Query().Get("fields") != googleTargetPendingOperationsProjection || req.URL.Query().Get("filter") != `(targetLink eq ".*\bhttps://www\.googleapis\.com/compute/v1/projects/example\-project/regions/us\-central1/routers/example\-router\b.*")(status ne DONE)` {
					t.Fatal("unsafe pending operation request")
				}
				body, status := `{"items":[]}`, 200
				switch fault {
				case "operation occupied":
					body = `{"items":[{"id":"77","status":"RUNNING"}]}`
				case "done returned":
					body = `{"items":[{"id":"77","status":"DONE"}]}`
				case "empty item":
					body = `{"items":[{}]}`
				case "denied":
					status = 403
					body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
				case "late denied":
					if calls == 1 {
						body = `{"nextPageToken":"second"}`
					} else {
						status = 403
						body = `{}`
					}
				case "malformed":
					body = `{"items":null}`
				case "cancel":
					cancel()
					return nil, req.Context().Err()
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
			err := c.readRouterCreationAbsence(ctx, common, "example-router")
			if (err == nil) != (fault == "none") || err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("unsafe preparation absence", err)
			}
			want := 1
			if strings.HasPrefix(fault, "router ") || fault == "project drift" || fault == "expired" {
				want = 0
			}
			if fault == "late denied" {
				want = 2
			}
			if fault == "none" {
				if err := c.readRouterCreationAbsence(ctx, common, "example-router"); err != nil {
					t.Fatal(err)
				}
				want = 2
				if counts[2] != 4 {
					t.Fatal("pending identity observations reused", counts)
				}
			}
			wantRouters := 1
			if fault == "none" {
				wantRouters = 2
			}
			if fault == "expired" || fault == "project drift" {
				wantRouters = 0
			}
			if routerCalls != wantRouters {
				t.Fatal("router absence reused or retried", routerCalls)
			}
			if calls != want {
				t.Fatal("pending operation reused or retried", calls)
			}
			for _, call := range commandLog(t, sdk) {
				if strings.Contains(call, "routers list") || strings.Contains(call, "operations list") || strings.Contains(call, " create ") || strings.Contains(call, " delete ") || strings.Contains(call, " update ") {
					t.Fatal("legacy fallback or mutation", call)
				}
			}
		})
	}
}

func TestGoogleRouterPendingLegacyAbsence(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, _, sdk := googleSnapshotClientFixture(t, r)
	c.googleIdentity = nil
	scriptResponse(t, sdk, "compute_routers_list", "[]", 0)
	scriptResponse(t, sdk, "compute_operations_list", "[]", 0)
	// The legacy gcloud transport is gone: without the selected official
	// identity the absence read refuses and never falls back to a command.
	if err := c.readRouterCreationAbsence(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}, "example-router"); err == nil {
		t.Fatal("absence proven without the official identity")
	}
	for _, call := range commandLog(t, sdk) {
		if strings.Contains(call, "routers list") || strings.Contains(call, "operations list") {
			t.Fatal("legacy transport fallback", call)
		}
	}
}
