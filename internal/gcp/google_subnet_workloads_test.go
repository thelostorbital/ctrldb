// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleSubnetWorkloadsCleanup(t *testing.T) {
	for _, fault := range []string{"empty", "other subnet", "paged", "same subnet", "second nic", "duplicate id", "missing nic", "missing subnet", "cross projection", "unknown", "case", "null", "duplicate key", "partial", "warning", "denied", "quota", "late denied", "cycle", "identity drift", "cancel", "expired"} {
		t.Run(fault, func(t *testing.T) {
			expected := networkSubnetRouteTarget(t)
			c, fake := testNetworkClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "expired" {
				var stop context.CancelFunc
				ctx, stop = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer stop()
			}
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && calls > 0 && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/aggregated/instances" || req.URL.Query().Get("fields") != googleSubnetWorkloadsProjection || req.URL.Query().Has("filter") || req.URL.Query().Has("returnPartialSuccess") || req.URL.Query().Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unsafe workload request")
				}
				rows := `[{"id":"18446744073709551615","networkInterfaces":[{"subnetwork":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/other-subnet"}]}]`
				status := 200
				switch fault {
				case "empty", "identity drift":
					rows = `[]`
				case "same subnet":
					rows = strings.ReplaceAll(rows, "other-subnet", expected.resource.Name)
				case "second nic":
					rows = `[{"id":"8001","networkInterfaces":[{"subnetwork":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/other-subnet"},{"subnetwork":"https://www.googleapis.com/compute/v1/` + expected.resource.ProviderID + `"}]}]`
				case "duplicate id":
					rows = `[` + rows[1:len(rows)-1] + `,` + rows[1:len(rows)-1] + `]`
				case "missing nic":
					rows = `[{"id":"8001"}]`
				case "missing subnet":
					rows = `[{"id":"8001","networkInterfaces":[{}]}]`
				case "cross projection":
					rows = strings.ReplaceAll(rows, `"subnetwork":`, `"network":`)
				case "unknown":
					rows = strings.ReplaceAll(rows, `"subnetwork":`, `"unexpected":`)
				case "case":
					rows = strings.ReplaceAll(rows, `"subnetwork":`, `"Subnetwork":`)
				case "null":
					rows = `null`
				case "denied":
					status = 403
				case "quota":
					status = 429
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				body := `{"items":{"zones/us-central1-a":{"instances":` + rows + `}}}`
				switch fault {
				case "paged", "late denied":
					if calls == 1 {
						body = `{"items":{"zones/us-east1-ai1a":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}},"nextPageToken":"second"}`
					} else {
						if req.URL.Query().Get("pageToken") != "second" {
							t.Fatal("lost page token")
						}
						if fault == "late denied" {
							status = 403
						}
					}
				case "cycle":
					body = `{"nextPageToken":"same"}`
				case "duplicate key":
					body = `{"items":{},"items":{}}`
				case "partial":
					body = `{"unreachables":["us-central1"]}`
				case "warning":
					body = `{"warning":{"code":"UNKNOWN"}}`
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			positive := fault == "empty" || fault == "other subnet" || fault == "paged"
			var err error
			if positive {
				err = c.requireNoSubnetWorkloads(ctx, expected)
			} else {
				err = c.requireNoSubnetDependents(ctx, expected)
			}
			want := 1
			if fault == "paged" || fault == "late denied" || fault == "cycle" {
				want = 2
			}
			if fault == "expired" {
				want = 0
			}
			if calls != want || len(fake.calls) != 0 {
				t.Fatal("fallback, retry or read after rejection", calls, len(fake.calls))
			}
			if positive {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			kind := NetworkFailureSchema
			switch fault {
			case "same subnet", "second nic":
				kind = NetworkFailureDrift
			case "denied", "quota", "late denied", "identity drift", "cancel", "expired":
				kind = NetworkFailureProcess
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
		})
	}
}

func TestGoogleWorkloadProjectionsRemainClosed(t *testing.T) {
	for _, subnet := range []bool{false, true} {
		field := "subnetwork"
		if subnet {
			field = "network"
		}
		raw := []byte(`{"items":{"zones/us-central1-a":{"instances":[{"id":"123","networkInterfaces":[{"` + field + `":"foreign"}]}]}}}`)
		if _, ok := parseGoogleFirewallWorkloads(raw, subnet); ok {
			t.Fatal("cross-projection field accepted")
		}
	}
}
