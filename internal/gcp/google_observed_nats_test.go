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
)

func TestGoogleObservedNATs(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		status           int
	}{
		{"present", `{"nats":[{"name":"example-nat","natIpAllocateOption":"AUTO_ONLY","sourceSubnetworkIpRangesToNat":"ALL_SUBNETWORKS_ALL_IP_RANGES","type":"PUBLIC"}]}`, `[{"name":"example-nat","natIpAllocateOption":"AUTO_ONLY","sourceSubnetworkIpRangesToNat":"ALL_SUBNETWORKS_ALL_IP_RANGES","type":"PUBLIC"}]`, 200},
		{"empty", `{"nats":[]}`, `[]`, 200}, {"omitted", `{}`, `[]`, 200},
		{"foreign retained", `{"nats":[{"name":"foreign"}]}`, `[{"name":"foreign"}]`, 200},
		{"null", `{"nats":null}`, "", 200}, {"unknown", `{"extra":true}`, "", 200}, {"case", `{"Nats":[]}`, "", 200}, {"nested case", `{"nats":[{"Name":"nat"}]}`, "", 200},
		{"duplicate", `{"nats":[],"nats":[]}`, "", 200}, {"malformed", `{`, "", 200}, {"null row", `{"nats":[null]}`, "", 200},
		{"denied", `{"error":{"message":"SYNTHETIC_SECRET"}}`, "", 403}, {"absent router", `{}`, "", 404}, {"quota", `{}`, "", 429}, {"transient", `{}`, "", 503}, {"cancel", `{}`, "", 200},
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
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/routers/example-router" || req.URL.Query().Get("fields") != googleObservedNATFields || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unsafe request")
				}
				if tc.name == "cancel" {
					cancel()
					return nil, ctx.Err()
				}
				return inheritedRoleHTTPResponse(req, tc.body, tc.status), nil
			})
			got, err := r.observedNATs(ctx, googleObservedNATTarget{Identity: googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, Region: "us-central1", Name: "example-router"})
			if calls != 1 {
				t.Fatal("unexpected retry", calls)
			}
			if tc.want != "" {
				if err != nil || string(got) != tc.want {
					t.Fatal("projection changed", err, string(got))
				}
				return
			}
			if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("failure lost or leaked", err)
			}
			var process *googleObservedNATProcessError
			if errors.As(err, &process) != (tc.status != 200 || tc.name == "cancel") {
				t.Fatal("error classification changed", err)
			}
		})
	}
}

func TestGoogleObservedNATCapabilityAndBounds(t *testing.T) {
	target := googleObservedNATTarget{Identity: googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, Region: "us-central1", Name: "example-router"}
	for _, fault := range []string{"method", "host", "path", "query", "conditional", "body", "oversize"} {
		t.Run(fault, func(t *testing.T) {
			u, _ := url.Parse("https://compute.googleapis.com" + target.path())
			req := &http.Request{Method: "GET", URL: u, Header: make(http.Header)}
			switch fault {
			case "method":
				req.Method = "POST"
			case "host":
				req.URL.Host = "example.invalid"
			case "path":
				req.URL.Path += "/unexpected"
			case "query":
				req.URL.RawQuery = "pageToken=x"
			case "conditional":
				req.Header.Set("If-None-Match", "old")
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			}
			calls := 0
			transport := &googleObservedNATHTTP{target: target, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if fault != "oversize" {
					t.Fatal("unsafe dispatch")
				}
				return inheritedRoleHTTPResponse(req, strings.Repeat(" ", int(readStdoutLimit)+1), 200), nil
			})}
			if _, err := transport.RoundTrip(req); err == nil || transport.success {
				t.Fatal("unsafe response accepted")
			}
			if fault == "oversize" && calls != 1 {
				t.Fatal("oversize dispatch count")
			}
		})
	}
}
