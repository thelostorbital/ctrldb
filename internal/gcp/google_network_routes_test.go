// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleNetworkRoutesProjectionAndPages(t *testing.T) {
	for _, priority := range []string{"0", "1000"} {
		t.Run(priority, func(t *testing.T) {
			wire := strings.ReplaceAll(networkRoutesFixture(), "ctrldb-test-vpc", "ctrldb-example-network")
			wire = strings.ReplaceAll(wire, `"priority":1000`, `"priority":`+priority)
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/global/routes" || req.URL.Query().Get("fields") != "items(id,name,selfLink,network,creationTimestamp,destRange,nextHopGateway,priority,tags),nextPageToken,warning(code)" || req.URL.Query().Get("filter") != fictionalRouteFilter || req.URL.Query().Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("wrong route projection")
				}
				if calls == 1 {
					if req.URL.Query().Has("pageToken") {
						t.Fatal("initial cursor")
					}
					return inheritedRoleHTTPResponse(req, `{"warning":{"code":"NO_RESULTS_ON_PAGE"},"nextPageToken":"second"}`, 200), nil
				}
				if calls != 2 || req.URL.Query().Get("pageToken") != "second" {
					t.Fatal("pagination")
				}
				return inheritedRoleHTTPResponse(req, `{"items":`+strings.ReplaceAll(wire, `"tags":null`, `"tags":[]`)+`}`, 200), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			raw, err := c.readNetworkRoutes(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, fictionalRouteNetwork)
			var got, want []networkRouteWire
			if err != nil || calls != 2 || decodeNetworkProviderJSON(raw, &got) != nil || decodeNetworkProviderJSON([]byte(wire), &want) != nil {
				t.Fatal("projection failed", err)
			}
			a, _ := json.Marshal(got)
			b, _ := json.Marshal(want)
			if !bytes.Equal(a, b) {
				t.Fatal("canonical network route changed")
			}
		})
	}
}

func TestGoogleNetworkRoutesRejectProjectionDrift(t *testing.T) {
	for _, fault := range []string{"excluded field", "empty excluded field", "folded field", "unknown", "malformed", "null", "denied", "late denied", "repeated token", "wrong network", "canceled", "project", "network", "number"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			wire := strings.ReplaceAll(networkRoutesFixture(), "ctrldb-test-vpc", "ctrldb-example-network")
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				body, status := `{"items":`+wire+`}`, 200
				switch fault {
				case "excluded field":
					body = strings.Replace(body, `"id":`, `"nextHopNetwork":"foreign","id":`, 1)
				case "empty excluded field":
					body = strings.Replace(body, `"id":`, `"nextHopNetwork":"","id":`, 1)
				case "folded field":
					body = strings.Replace(body, `"id":`, `"ID":`, 1)
				case "unknown":
					body = strings.Replace(body, `"id":`, `"extra":true,"id":`, 1)
				case "malformed":
					body = "{"
				case "null":
					body = "null"
				case "wrong network":
					body = strings.ReplaceAll(body, "ctrldb-example-network", "foreign-network")
				case "denied":
					status = 403
					body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
				case "late denied":
					if calls == 1 {
						body = `{"nextPageToken":"second"}`
					} else {
						status = 403
						body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
					}
				case "repeated token":
					body = `{"nextPageToken":"second"}`
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			network := fictionalRouteNetwork
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "canceled":
				cancel()
			case "project":
				common.project = "foreign-project"
			case "network":
				network = "projects/example-project/global/networks/../foreign"
			case "number":
				common.projectNumber = ""
			}
			raw, err := c.readNetworkRoutes(ctx, common, network)
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("unsafe route evidence", err)
			}
			want := 1
			switch fault {
			case "canceled", "project", "network", "number":
				want = 0
			case "late denied", "repeated token":
				want = 2
			}
			if calls != want {
				t.Fatal("unexpected reads", calls)
			}
		})
	}
}
