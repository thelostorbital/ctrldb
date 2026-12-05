// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestGoogleNATOwnersPages(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls := r.base, 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		q := req.URL.Query()
		if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/routers" || q.Get("filter") != "id eq 18446744073709551615" || q.Get("fields") != googleNATOwnersProjection || q.Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("incorrect scoped request")
		}
		if calls == 1 {
			return inheritedRoleHTTPResponse(req, `{"items":[{"name":"example-router","id":"18446744073709551615"}],"nextPageToken":"second"}`, 200), nil
		}
		if calls != 2 || q.Get("pageToken") != "second" {
			t.Fatal("pagination or retry changed")
		}
		return inheritedRoleHTTPResponse(req, `{"items":[{}, {"name":"prefix-example-router-suffix"}]}`, 200), nil
	})
	target := googleNATOwnerTarget{Identity: googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, Region: "us-central1", ID: "18446744073709551615"}
	got, err := r.natOwners(context.Background(), target)
	if err != nil || calls != 2 || string(got) != `[{"id":"18446744073709551615","name":"example-router"},{},{"name":"prefix-example-router-suffix"}]` || emptyNetworkInventory(got) {
		t.Fatal("blocking rows lost", string(got), err)
	}
}

func TestGoogleNATOwnersFailures(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"denied", `{"error":{"message":"SYNTHETIC_SECRET"}}`, 403},
		{"quota", `{}`, 429}, {"transient", `{}`, 503},
		{"malformed", `{`, 200}, {"null", `null`, 200},
		{"duplicate", `{"items":[],"items":[]}`, 200},
		{"unknown", `{"extra":true}`, 200}, {"case", `{"Items":[]}`, 200},
		{"null items", `{"items":null}`, 200}, {"null row", `{"items":[null]}`, 200},
		{"NAT casing", `{"items":[{"Nats":[{"name":"nat"}]}]}`, 200},
		{"nested casing", `{"items":[{"nats":[{"Name":"nat"}]}]}`, 200},
		{"encrypted casing", `{"items":[{"EncryptedInterconnectRouter":true}]}`, 200},
		{"duplicate casing", `{"items":[{"name":"one","Name":"two"}]}`, 200},
		{"wrong field", `{"items":[{"gatewayAddress":"unexpected"}]}`, 200},
		{"warning", `{"warning":{"code":"UNREACHABLE"}}`, 200},
		{"cycle", `{"nextPageToken":"again"}`, 200},
		{"late denied", `{"nextPageToken":"again"}`, 200},
		{"cancel", `{}`, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if tc.name == "cancel" {
					cancel()
					return nil, req.Context().Err()
				}
				if tc.name == "late denied" && calls == 2 {
					return inheritedRoleHTTPResponse(req, `{}`, 403), nil
				}
				return inheritedRoleHTTPResponse(req, tc.body, tc.status), nil
			})
			got, err := r.natOwners(ctx, googleNATOwnerTarget{Identity: googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, Region: "us-central1", ID: "18446744073709551615"})
			want := 1
			if tc.name == "cycle" || tc.name == "late denied" {
				want = 2
			}
			if err == nil || len(got) != 0 || calls != want || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("failure accepted, retried or leaked", err, calls)
			}
		})
	}
}

func TestGoogleNATOwnersCapabilityAndBound(t *testing.T) {
	name := "18446744073709551615"
	request := func() *http.Request {
		u, _ := url.Parse("https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1/routers")
		q := u.Query()
		q.Set("filter", googleNATOwnersFilter(name))
		q.Set("maxResults", "500")
		u.RawQuery = q.Encode()
		return &http.Request{Method: http.MethodGet, URL: u, Header: make(http.Header)}
	}
	for _, fault := range []string{"method", "host", "path", "filter", "duplicate", "partial", "body", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			transport := &googleNATOwnersHTTP{project: "example-project", region: "us-central1", name: name, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
			req := request()
			q := req.URL.Query()
			switch fault {
			case "method":
				req.Method = http.MethodPost
			case "host":
				req.URL.Host = "example.invalid"
			case "path":
				req.URL.Path = "/compute/v1/projects/example-project/global/firewalls"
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
	transport := &googleNATOwnersHTTP{project: "example-project", region: "us-central1", name: name, bytes: readStdoutLimit - 4, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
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
