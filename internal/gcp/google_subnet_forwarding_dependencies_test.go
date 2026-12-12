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

func TestGoogleSubnetForwardingDependencies(t *testing.T) {
	for _, fault := range []string{"empty", "no subnet", "empty subnet", "other subnet", "global", "paged", "same subnet", "duplicate id", "missing id", "invalid id", "invalid subnet", "null row", "unknown", "case", "null", "duplicate key", "partial", "warning", "populated zone", "denied", "quota", "late denied", "cycle", "identity drift", "cancel", "expired"} {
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
			base, calls, laterReads := r.base, 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && calls > 0 && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != "GET" {
					t.Fatal("mutation")
				}
				if strings.HasSuffix(req.URL.Path, "/aggregated/instances") || strings.HasSuffix(req.URL.Path, "/aggregated/addresses") {
					return inheritedRoleHTTPResponse(req, `{}`, 200), nil
				}
				if strings.HasSuffix(req.URL.Path, "/aggregated/routers") {
					laterReads++
					return inheritedRoleHTTPResponse(req, `{}`, 200), nil
				}
				calls++
				if req.URL.Path != "/compute/v1/projects/example-project/aggregated/forwardingRules" || req.URL.Query().Get("fields") != googleForwardingDependenciesProjection || req.URL.Query().Get("includeAllScopes") != "true" || req.URL.Query().Has("filter") || req.URL.Query().Has("returnPartialSuccess") || req.URL.Query().Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unsafe dependency request")
				}
				rows := `[{"id":"18446744073709551615","subnetwork":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/other-subnet"}]`
				status := 200
				scope := "regions/us-central1"
				switch fault {
				case "empty", "identity drift":
					rows = `[]`
				case "no subnet", "global":
					rows = `[{"id":"18446744073709551615"}]`
					if fault == "global" {
						scope = "global"
					}
				case "empty subnet":
					rows = `[{"id":"8001","subnetwork":""}]`
				case "same subnet":
					rows = strings.ReplaceAll(rows, "other-subnet", expected.resource.Name)
				case "duplicate id":
					rows = `[` + rows[1:len(rows)-1] + `,` + rows[1:len(rows)-1] + `]`
				case "missing id":
					rows = `[{}]`
				case "invalid id":
					rows = `[{"id":"0"}]`
				case "invalid subnet":
					rows = `[{"id":"8001","subnetwork":"untrusted"}]`
				case "null row":
					rows = `[null]`
				case "unknown":
					rows = `[{"id":"8001","name":"unrequested"}]`
				case "case":
					rows = `[{"ID":"8001"}]`
				case "null":
					rows = `null`
				case "populated zone":
					scope = "zones/us-central1-a"
				case "denied":
					status = 403
				case "quota":
					status = 429
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				body := `{"items":{"` + scope + `":{"forwardingRules":` + rows + `}}}`
				switch fault {
				case "paged", "late denied":
					if calls == 1 {
						body = `{"items":{"global":{"forwardingRules":[{"id":"8001"}]},"zones/us-east1-ai1a":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}},"nextPageToken":"second"}`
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
			err := c.requireNoSubnetDependents(ctx, expected)
			positive := fault == "empty" || fault == "no subnet" || fault == "empty subnet" || fault == "other subnet" || fault == "global" || fault == "paged"
			want := 1
			if fault == "paged" || fault == "late denied" || fault == "cycle" {
				want = 2
			}
			if fault == "expired" {
				want = 0
			}
			wantLegacy := 0
			if positive {
				wantLegacy = 1
			}
			if calls != want || len(fake.calls) != 0 || laterReads != wantLegacy {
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
			case "same subnet":
				kind = NetworkFailureDrift
			case "denied", "quota", "late denied", "identity drift", "cancel", "expired":
				kind = NetworkFailureProcess
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
		})
	}
}

func TestGoogleSubnetReferenceProjectionsRemainClosed(t *testing.T) {
	for _, forwarding := range []bool{false, true} {
		field := "forwardingRules"
		if forwarding {
			field = "addresses"
		}
		raw := []byte(`{"items":{"global":{"` + field + `":[{"id":"123"}]}}}`)
		if _, ok := parseGoogleSubnetReferenceDependencies(raw, forwarding); ok {
			t.Fatal("cross-projection collection accepted")
		}
	}
}

func TestGoogleForwardingDependenciesCapability(t *testing.T) {
	for _, fault := range []string{"method", "host", "path", "filter", "partial", "fields", "conditional", "page size", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			req, err := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/forwardingRules", nil)
			if err != nil {
				t.Fatal(err)
			}
			q := req.URL.Query()
			q.Set("maxResults", "500")
			q.Set("includeAllScopes", "true")
			switch fault {
			case "method":
				req.Method = "POST"
			case "host":
				req.URL.Host = "foreign.example"
			case "path":
				req.URL.Path = "/compute/v1/projects/foreign-project/aggregated/forwardingRules"
			case "filter":
				q.Set("filter", "network eq .* ")
			case "partial":
				q.Set("returnPartialSuccess", "true")
			case "fields":
				q.Set("fields", "items")
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "page size":
				q.Set("maxResults", "1")
			case "duplicate":
				q.Add("maxResults", "500")
			}
			req.URL.RawQuery = q.Encode()
			transport := &googleForwardingDependenciesHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("expanded read capability dispatched")
				return nil, nil
			})}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("expanded capability accepted")
			}
		})
	}
}
