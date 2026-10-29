// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestGoogleNetworkFirewallDependenciesPages(t *testing.T) {
	for _, rows := range []string{`[]`, `[{}]`, `[{"id":"0"}]`, `[{"id":"18446744073709551615"}]`} {
		t.Run(rows, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/firewalls" || req.URL.Query().Get("fields") != "items(id),nextPageToken,warning(code)" || req.URL.Query().Get("filter") != fictionalRouteFilter || req.URL.Query().Get("maxResults") != "500" || req.URL.Query().Has("returnPartialSuccess") || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unsafe dependency request")
				}
				if calls == 1 {
					return inheritedRoleHTTPResponse(req, `{"warning":{"code":"NO_RESULTS_ON_PAGE"},"nextPageToken":"second"}`, 200), nil
				}
				if calls != 2 || req.URL.Query().Get("pageToken") != "second" {
					t.Fatal("pagination or retry")
				}
				return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
			})
			raw, err := r.networkFirewallDependencies(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, fictionalRouteNetwork)
			var got, want []json.RawMessage
			if err != nil || json.Unmarshal(raw, &got) != nil || json.Unmarshal([]byte(rows), &want) != nil || len(got) != len(want) || calls != 2 {
				t.Fatal("lost dependency rows", err, calls)
			}
			if len(got) > 0 {
				a, _ := json.Marshal(got[0])
				b, _ := json.Marshal(want[0])
				if string(a) != string(b) {
					t.Fatal("changed id representation")
				}
			}
			if emptyNetworkInventory(raw) != (rows == `[]`) {
				t.Fatal("blocking row became absence")
			}
		})
	}
}

func TestGoogleNetworkFirewallDependenciesRejectPartial(t *testing.T) {
	for _, fault := range []string{"null", "unknown", "case", "duplicate", "scope", "unreachable", "warning", "contradiction", "row null", "row duplicate", "row field", "denied", "quota", "late denied", "cycle", "cancel", "invalid target"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				body, status := `{}`, 200
				switch fault {
				case "null":
					body = `{"items":null}`
				case "unknown":
					body = `{"unexpected":[]}`
				case "case":
					body = `{"Items":{}}`
				case "duplicate":
					body = `{"items":[],"items":[]}`
				case "scope":
					body = `{"items":{"zones/us-central1-a":{}}}`
				case "unreachable":
					body = `{"unreachables":["us-east1"]}`
				case "warning":
					body = `{"warning":{"code":"UNKNOWN"}}`
				case "contradiction":
					body = `{"items":[{}],"warning":{"code":"NO_RESULTS_ON_PAGE"}}`
				case "row null":
					body = `{"items":[null]}`
				case "row duplicate":
					body = `{"items":[{"id":"1","id":"2"}]}`
				case "row field":
					body = `{"items":[{"name":"x"}]}`
				case "denied":
					status = 403
					body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
				case "quota":
					status = 429
				case "late denied":
					if calls == 1 {
						body = `{"nextPageToken":"second"}`
					} else {
						status = 403
					}
				case "cycle":
					body = `{"nextPageToken":"same"}`
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			network := fictionalRouteNetwork
			if fault == "invalid target" {
				network = "projects/foreign-project/global/networks/example-network"
			}
			raw, err := r.networkFirewallDependencies(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, network)
			want := 1
			if fault == "late denied" || fault == "cycle" {
				want = 2
			}
			if fault == "invalid target" {
				want = 0
			}
			if err == nil || len(raw) != 0 || calls != want || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("unsafe absence or retry", err, calls)
			}
		})
	}
}

func TestGoogleNetworkFirewallDependenciesCleanupRejectsBeforeApproval(t *testing.T) {
	for _, fault := range []string{"present", "missing id", "denied", "malformed", "identity drift", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			item := deletionItem(t)
			c, fake := testNetworkClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, calls := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && calls > 0 && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != "GET" {
					t.Fatal("mutation dispatched")
				}
				switch {
				case strings.HasSuffix(req.URL.Path, "/global/operations"):
					return inheritedRoleHTTPResponse(req, `{"items":`+networkInsertionFixture()+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/global/routes"):
					return inheritedRoleHTTPResponse(req, `{"items":`+strings.ReplaceAll(networkRoutesFixture(), `"tags":null`, `"tags":[]`)+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/aggregated/subnetworks"):
					return inheritedRoleHTTPResponse(req, `{}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/aggregated/routers"):
					return inheritedRoleHTTPResponse(req, `{}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/global/firewalls"):
					calls++
					body, status := `{"items":[{"id":"42"}]}`, 200
					switch fault {
					case "missing id":
						body = `{"items":[{}]}`
					case "denied":
						status = 403
					case "malformed":
						body = `{"items":null}`
					case "identity drift":
						body = `{}`
					case "cancel":
						cancel()
						return nil, ctx.Err()
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				default:
					t.Fatal("read after blocking dependency")
					return nil, nil
				}
			})
			approvals := 0
			_, err := c.deleteRecordedNetwork(ctx, item, func() error { approvals++; return nil })
			if err == nil || calls != 1 || approvals != 0 || len(fake.calls) != 0 {
				t.Fatal("dependency failure reached approval or mutation", err, calls, approvals, len(fake.calls))
			}
		})
	}
}

func TestGoogleNetworkFirewallDependenciesCapability(t *testing.T) {
	for _, fault := range []string{"method", "host", "path", "filter", "partial", "fields", "conditional", "page size", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			req, err := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/global/firewalls", nil)
			if err != nil {
				t.Fatal(err)
			}
			q := req.URL.Query()
			q.Set("maxResults", "500")
			q.Set("filter", fictionalRouteFilter)
			switch fault {
			case "method":
				req.Method = "POST"
			case "host":
				req.URL.Host = "foreign.example"
			case "path":
				req.URL.Path = "/compute/v1/projects/foreign-project/global/firewalls"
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
			transport := &googleNetworkFirewallDependenciesHTTP{project: "example-project", selection: googleGlobalIDSelection{collection: googleGlobalFirewalls, network: fictionalRouteNetwork}, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("expanded read capability dispatched")
				return nil, nil
			})}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("expanded capability accepted")
			}
		})
	}
}
