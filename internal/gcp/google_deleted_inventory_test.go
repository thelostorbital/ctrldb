// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleDeletedInventory(t *testing.T) {
	for _, collection := range []googleGlobalIDCollection{googleGlobalNetworks, googleGlobalFirewalls, googleGlobalRoutes} {
		for _, fault := range []string{"empty", "paged", "present", "missing id", "zero id", "denied", "quota", "late denied", "cycle", "null", "unknown", "duplicate key", "warning", "identity drift", "cancel", "expired"} {
			t.Run(string(collection)+"/"+fault, func(t *testing.T) {
				expected := deletionItem(t).expected
				if collection == googleGlobalFirewalls {
					expected.resource.Kind = bootstrap.ResourceFirewall
				}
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
					if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/"+string(collection) || req.URL.Query().Get("filter") != "id eq 18446744073709551615" || req.URL.Query().Get("fields") != googleNetworkFirewallDependenciesProjection || req.URL.Query().Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
						t.Fatal("unsafe absence read")
					}
					body, status := `{}`, 200
					switch fault {
					case "present":
						body = `{"items":[{"id":"18446744073709551615"}]}`
					case "missing id":
						body = `{"items":[{}]}`
					case "zero id":
						body = `{"items":[{"id":"0"}]}`
					case "denied":
						status = 403
					case "quota":
						status = 429
					case "null":
						body = `{"items":null}`
					case "unknown":
						body = `{"items":[{"name":"not-requested"}]}`
					case "duplicate key":
						body = `{"items":[],"items":[]}`
					case "warning":
						body = `{"warning":{"code":"UNKNOWN"}}`
					case "cycle":
						body = `{"nextPageToken":"same"}`
					case "cancel":
						cancel()
						return nil, ctx.Err()
					case "paged", "late denied":
						if calls%2 == 1 {
							body = `{"nextPageToken":"second"}`
						} else {
							if req.URL.Query().Get("pageToken") != "second" {
								t.Fatal("pagination")
							}
							if fault == "late denied" {
								status = 403
							}
						}
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				})
				raw, err := c.readDeletedInventory(ctx, expected, "18446744073709551615", collection == googleGlobalRoutes)
				positive := fault == "empty" || fault == "paged" || fault == "present" || fault == "missing id" || fault == "zero id"
				if positive {
					if err != nil || emptyNetworkInventory(raw) != (fault == "empty" || fault == "paged") {
						t.Fatal("changed absence decision", err)
					}
				} else if err == nil {
					t.Fatal("unverified absence accepted")
				}
				want := 1
				if fault == "paged" || fault == "late denied" || fault == "cycle" {
					want = 2
				}
				if fault == "expired" {
					want = 0
				}
				if calls != want || len(fake.calls) != 0 {
					t.Fatal("retry or fallback", calls, len(fake.calls))
				}
			})
		}
	}
}

func TestGoogleDeletedInventorySelection(t *testing.T) {
	for _, selection := range []googleGlobalIDSelection{
		{collection: googleGlobalNetworks},
		{collection: googleGlobalFirewalls, id: "0"},
		{collection: googleGlobalRoutes, id: "18446744073709551616"},
		{collection: "disks", id: "1001"},
		{collection: googleGlobalFirewalls, id: "1001", network: fictionalRouteNetwork},
	} {
		r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		_, err := r.globalIDInventory(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, selection)
		if err == nil || counts[1] != 0 || counts[2] != 0 {
			t.Fatal("invalid selection dispatched")
		}
	}
}

func TestGoogleDeletedInventoryCapability(t *testing.T) {
	for _, collection := range []googleGlobalIDCollection{googleGlobalNetworks, googleGlobalFirewalls, googleGlobalRoutes} {
		for _, fault := range []string{"method", "path", "filter", "fields", "partial", "duplicate", "body"} {
			t.Run(string(collection)+"/"+fault, func(t *testing.T) {
				req, err := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/global/"+string(collection), nil)
				if err != nil {
					t.Fatal(err)
				}
				q := req.URL.Query()
				q.Set("maxResults", "500")
				q.Set("filter", "id eq 1001")
				switch fault {
				case "method":
					req.Method = "DELETE"
				case "path":
					req.URL.Path += "/1001"
				case "filter":
					q.Set("filter", "id eq 1002")
				case "fields":
					q.Set("fields", "items")
				case "partial":
					q.Set("returnPartialSuccess", "true")
				case "duplicate":
					q.Add("filter", "id eq 1001")
				case "body":
					req.Body = http.NoBody
					req, err = http.NewRequest("GET", req.URL.String(), strings.NewReader("mutation"))
					if err != nil {
						t.Fatal(err)
					}
				}
				req.URL.RawQuery = q.Encode()
				transport := &googleNetworkFirewallDependenciesHTTP{project: "example-project", selection: googleGlobalIDSelection{collection: collection, id: "1001"}, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
					t.Fatal("expanded capability dispatched")
					return nil, nil
				})}
				if _, err := transport.RoundTrip(req); err == nil {
					t.Fatal("expanded capability accepted")
				}
			})
		}
	}
}
