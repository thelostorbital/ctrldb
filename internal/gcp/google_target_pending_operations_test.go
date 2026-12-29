// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestGoogleTargetPendingOperationsPages(t *testing.T) {
	for _, scope := range []googleOperationScope{{kind: "global"}, {kind: "regions", location: "us-central1"}} {
		t.Run(scope.kind, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			path, _ := scope.path()
			resource := "projects/example-project/" + path + "/networks/example-network"
			if scope.kind == "regions" {
				resource = "projects/example-project/" + path + "/routers/example-router"
			}
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				suffix := `global/networks/example\-network`
				if scope.kind == "regions" {
					suffix = `regions/us\-central1/routers/example\-router`
				}
				want := `(targetLink eq ".*\bhttps://www\.googleapis\.com/compute/v1/projects/example\-project/` + suffix + `\b.*")(status ne DONE)`
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/"+path+"/operations" || req.URL.Query().Get("filter") != want || req.URL.Query().Get("fields") != "items(id,status),nextPageToken,warning(code)" || req.URL.Query().Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("wrong pending-operation capability")
				}
				if calls == 1 {
					return inheritedRoleHTTPResponse(req, `{"items":[{"status":"RUNNING","id":"18446744073709551615"}],"nextPageToken":"second"}`, 200), nil
				}
				if calls != 2 || req.URL.Query().Get("pageToken") != "second" {
					t.Fatal("wrong pagination or retry")
				}
				return inheritedRoleHTTPResponse(req, `{"items":[{"id":"12","status":"DONE"},{}]}`, 200), nil
			})
			got, err := r.targetPendingOperations(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, scope, resource)
			if err != nil || calls != 2 || string(got) != `[{"id":"18446744073709551615","status":"RUNNING"},{"id":"12","status":"DONE"},{}]` || emptyNetworkInventory(got) {
				t.Fatal("blocking operation evidence lost", err, string(got))
			}
		})
	}
}

func TestGoogleTargetPendingOperationsFailures(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		process    bool
	}{
		{"denied", `{"error":{"message":"SYNTHETIC_SECRET"}}`, 403, true},
		{"quota", `{}`, 429, true}, {"transient", `{}`, 503, true},
		{"malformed", `{`, 200, false}, {"null", `null`, 200, false},
		{"unknown", `{"extra":true}`, 200, false}, {"case", `{"Items":[]}`, 200, false},
		{"duplicate", `{"items":[],"items":[]}`, 200, false},
		{"null items", `{"items":null}`, 200, false},
		{"warning", `{"warning":{"code":"UNREACHABLE"}}`, 200, false},
		{"warning case", `{"warning":{"Code":"NO_RESULTS_ON_PAGE"}}`, 200, false},
		{"wrong projection", `{"items":[{"name":"unexpected"}]}`, 200, false},
		{"cycle", `{"nextPageToken":"again"}`, 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				return inheritedRoleHTTPResponse(req, tc.body, tc.status), nil
			})
			got, err := r.targetPendingOperations(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, googleOperationScope{kind: "global"}, "projects/example-project/global/networks/example-network")
			var process *googleTargetPendingProcessError
			want := 1
			if tc.name == "cycle" {
				want = 2
			}
			if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || errors.As(err, &process) != tc.process || calls != want {
				t.Fatal("failure classification, retry or sanitization", err, calls)
			}
		})
	}
}

func TestGoogleTargetPendingOperationsInvalidScope(t *testing.T) {
	for _, resource := range []string{"projects/other-project/global/networks/example-network", "projects/example-project/global/networks/example-network/extra", "projects/example-project/global/disks/example-disk"} {
		r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid capability dispatched"); return nil, nil })
		if _, err := r.targetPendingOperations(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, googleOperationScope{kind: "global"}, resource); err == nil {
			t.Fatal("invalid resource accepted")
		}
	}
}

func TestGoogleTargetPendingOperationsLateFailure(t *testing.T) {
	for _, mode := range []string{"denial", "cancel", "deadline", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if calls == 1 {
					return inheritedRoleHTTPResponse(req, `{"items":[],"nextPageToken":"second"}`, 200), nil
				}
				if calls != 2 {
					t.Fatal("retry after failure")
				}
				switch mode {
				case "cancel":
					cancel()
					return nil, req.Context().Err()
				case "deadline":
					return nil, context.DeadlineExceeded
				case "malformed":
					return inheritedRoleHTTPResponse(req, `{"items":null}`, 200), nil
				default:
					return inheritedRoleHTTPResponse(req, `{}`, 403), nil
				}
			})
			got, err := r.targetPendingOperations(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, googleOperationScope{kind: "global"}, "projects/example-project/global/networks/example-network")
			var process *googleTargetPendingProcessError
			if err == nil || len(got) != 0 || calls != 2 || errors.As(err, &process) != (mode != "malformed") {
				t.Fatal("partial absence escaped or wrong error", err, calls)
			}
		})
	}
}

func TestGoogleTargetPendingOperationsEmptyPages(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls := r.base, 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if calls == 1 {
			return inheritedRoleHTTPResponse(req, `{"warning":{"code":"NO_RESULTS_ON_PAGE"},"nextPageToken":"second"}`, 200), nil
		}
		if calls != 2 {
			t.Fatal("unexpected page")
		}
		return inheritedRoleHTTPResponse(req, `{}`, 200), nil
	})
	got, err := r.targetPendingOperations(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, googleOperationScope{kind: "global"}, "projects/example-project/global/networks/example-network")
	if err != nil || calls != 2 || !emptyNetworkInventory(got) {
		t.Fatal("complete empty inventory failed", err)
	}
}

func TestGoogleTargetPendingOperationsCapabilityAndBound(t *testing.T) {
	resource := "projects/example-project/global/networks/example-network"
	request := func() *http.Request {
		u, _ := url.Parse("https://compute.googleapis.com/compute/v1/projects/example-project/global/operations")
		q := u.Query()
		q.Set("filter", googleTargetPendingFilter(resource))
		q.Set("maxResults", "500")
		u.RawQuery = q.Encode()
		return &http.Request{Method: http.MethodGet, URL: u, Header: make(http.Header)}
	}
	for _, fault := range []string{"method", "host", "path", "filter", "duplicate", "partial", "body", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			transport := &googleTargetPendingOperationsHTTP{project: "example-project", scopePath: "global", resource: resource, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
			req := request()
			q := req.URL.Query()
			switch fault {
			case "method":
				req.Method = http.MethodPost
			case "host":
				req.URL.Host = "example.invalid"
			case "path":
				req.URL.Path = "/compute/v1/projects/example-project/global/networks"
			case "filter":
				q.Set("filter", "status != DONE")
			case "duplicate":
				q.Add("maxResults", "500")
			case "partial":
				q.Set("returnPartialSuccess", "true")
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "conditional":
				req.Header.Set("If-None-Match", "old")
			}
			req.URL.RawQuery = q.Encode()
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe request accepted")
			}
		})
	}
	calls := 0
	transport := &googleTargetPendingOperationsHTTP{project: "example-project", scopePath: "global", resource: resource, bytes: readStdoutLimit - 4, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return inheritedRoleHTTPResponse(req, "{}", 200), nil
	})}
	for range 2 {
		response, err := transport.RoundTrip(request())
		if err != nil {
			t.Fatal("bounded page rejected", err)
		}
		_ = response.Body.Close()
	}
	if _, err := transport.RoundTrip(request()); err == nil || calls != 3 {
		t.Fatal("aggregate bound reset between pages")
	}
}

// Exact response keys must survive the typed client boundary: an aliased
// operation list or continuation token must never become verified absence.
func TestGooglePendingWrapperExactKeys(t *testing.T) {
	for _, kind := range []string{"address", "administrative firewall"} {
		for _, tc := range []struct {
			name, body string
			valid      bool
		}{
			{"empty", `{"items":[]}`, true},
			{"blocking operation", `{"items":[{"id":"18446744073709551615","status":"RUNNING"}]}`, true},
			{"list alias", `{"Items":[]}`, false},
			{"hidden list", `{"items":[],"ITEMS":[{"id":"1","status":"RUNNING"}]}`, false},
			{"token alias", `{"items":[],"NextPageToken":"more"}`, false},
			{"hidden token", `{"items":[],"nextPageToken":"","NEXTPageToken":"more"}`, false},
			{"id alias", `{"items":[{"ID":"1","status":"RUNNING"}]}`, false},
			{"mixed id", `{"items":[{"id":"1","ID":"1","status":"RUNNING"}]}`, false},
			{"status alias", `{"items":[{"id":"1","Status":"RUNNING"}]}`, false},
			{"mixed status", `{"items":[{"id":"1","status":"RUNNING","STATUS":"DONE"}]}`, false},
			{"warning alias", `{"items":[],"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`, false},
			{"mixed warning code", `{"items":[],"warning":{"code":"NO_RESULTS_ON_PAGE","Code":"NO_RESULTS_ON_PAGE"}}`, false},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
				original, calls := reader.base, 0
				reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return original.RoundTrip(req)
					}
					calls++
					if req.Method != "GET" || req.URL.Query().Get("fields") != googleTargetPendingOperationsProjection {
						t.Fatal("read scope changed")
					}
					return inheritedRoleHTTPResponse(req, tc.body, 200), nil
				})
				client := &ReadClient{googleIdentity: reader, commandTimeout: time.Second}
				common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
				var raw []byte
				var err error
				if kind == "address" {
					raw, err = client.readAddressPending(context.Background(), common, "us-central1", "example-address")
				} else {
					raw, err = client.readAdministrativeFirewallPending(context.Background(), common, "example-firewall")
				}
				if calls != 1 || (err == nil) != tc.valid {
					t.Fatal("exact-key rejection or dispatch count", err, calls)
				}
				if !tc.valid && len(raw) != 0 {
					t.Fatal("invalid response leaked partial absence evidence")
				}
				if tc.valid && emptyNetworkInventory(raw) != (tc.name == "empty") {
					t.Fatal("blocking operation hidden")
				}
			})
		}
	}
}
