// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleZonalOperationAdmissionAndDeadline(t *testing.T) {
	for _, fault := range []string{"deadline", "canceled", "identity", "project number", "name", "zone", "timeout", "kind"} {
		t.Run(fault, func(t *testing.T) {
			user := identityUserFixture
			if fault == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: 100 * time.Millisecond}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}
			name := "operation-example"
			switch fault {
			case "project number":
				common.projectNumber = "987654321"
			case "zone":
				common.zone = "../foreign"
			case "name":
				name = "../foreign"
			case "timeout":
				c.commandTimeout = readTimeout + time.Second
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			kind := googleZonalDiskInsertion
			if fault == "kind" {
				kind = googleZonalOperationKind(255)
			}
			raw, err := c.readZonalOperation(ctx, common, name, kind)
			want := 0
			if fault == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want {
				t.Fatal("unsafe or retried operation read", err, calls)
			}
		})
	}
}

func TestGoogleZonalOperationTransportRejectsBroaderAccess(t *testing.T) {
	target := googleZonalOperationTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "operation-example", "us-central1-a", googleZonalDiskInsertion}
	for _, fault := range []string{"method", "host", "path", "wait", "query", "conditional", "body"} {
		t.Run(fault, func(t *testing.T) {
			called := false
			tr := &googleZonalOperationHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { called = true; return nil, nil })}
			req, _ := http.NewRequest(http.MethodGet, "https://compute.googleapis.com"+target.path(), nil)
			switch fault {
			case "method":
				req.Method = http.MethodDelete
			case "host":
				req.URL.Host = "foreign.example"
			case "path":
				req.URL.Path += "-other"
			case "wait":
				req.URL.Path += "/wait"
			case "query":
				req.URL.RawQuery = "fields=*"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "body":
				req.Body = io.NopCloser(strings.NewReader("x"))
			}
			if _, err := tr.RoundTrip(req); err == nil || called {
				t.Fatal("broader operation request dispatched")
			}
		})
	}
}
