// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleSubnetParentCanonicalEvidence(t *testing.T) {
	for _, fault := range []string{"none", "id", "name", "foreign", "unknown", "duplicate", "folded", "null", "missing creation", "future", "malformed"} {
		t.Run(fault, func(t *testing.T) {
			submission, _, _, good := submittedSubnetFixture(t)
			raw := good
			switch fault {
			case "id":
				raw = strings.Replace(raw, `"id":"2001"`, `"id":"2999"`, 1)
			case "name":
				raw = strings.ReplaceAll(raw, "ctrldb-example-network", "foreign-network")
			case "foreign":
				raw = strings.ReplaceAll(raw, "example-project", "foreign-project")
			case "unknown":
				raw = `{"unexpected":true,` + raw[1:]
			case "duplicate":
				raw = `{"id":"2001",` + raw[1:]
			case "folded":
				raw = strings.Replace(raw, `"id":`, `"ID":`, 1)
			case "null":
				raw = "null"
			case "missing creation", "future":
				var value map[string]any
				if json.Unmarshal([]byte(raw), &value) != nil {
					t.Fatal("fixture")
				}
				if fault == "missing creation" {
					delete(value, "creationTimestamp")
				} else {
					value["creationTimestamp"] = fixedClock().Add(time.Hour).Format(time.RFC3339Nano)
				}
				encoded, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				raw = string(encoded)
			case "malformed":
				raw = "{"
			}
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", submission.target.Account), identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/networks/2001" || req.URL.Query().Get("fields") != "id,name,selfLink,creationTimestamp" || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" {
					t.Fatal("wrong parent capability")
				}
				return inheritedRoleHTTPResponse(req, raw, 200), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			got, err := c.readOriginalSubnetParent(context.Background(), commandContext{account: submission.target.Account, project: "example-project", projectNumber: "123456789"}, "2001")
			if err != nil || calls != 1 || string(got) != raw {
				t.Fatal("raw evidence lost", err)
			}
			canonical, err := matchSubnetParent(got, submission.target, fixedClock())
			if fault == "none" {
				want, e := matchSubnetParent([]byte(good), submission.target, fixedClock())
				if e != nil || err != nil || !bytes.Equal(canonical, want) {
					t.Fatal("canonical parent changed", err)
				}
			} else if err == nil || len(canonical) != 0 {
				t.Fatal("unsafe parent accepted")
			}
		})
	}
}

func TestGoogleSubnetParentFailuresAndAdmission(t *testing.T) {
	for _, fault := range []string{"403", "404", "429", "503", "oversized", "identity", "project number", "name selector", "deadline", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			user := identityUserFixture
			if fault == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			calls, base := 0, r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if fault == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				code := map[string]int{"403": 403, "404": 404, "429": 429, "503": 503}[fault]
				body := `{"error":{"message":"sensitive detail"}}`
				if fault == "oversized" {
					code, body = 200, strings.Repeat(" ", int(readStdoutLimit)+1)
				}
				return inheritedRoleHTTPResponse(req, body, code), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: 100 * time.Millisecond, clock: fixedClock}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			id := "2001"
			if fault == "project number" {
				common.projectNumber = "987654321"
			}
			if fault == "name selector" {
				id = "example-network"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readOriginalSubnetParent(ctx, common, id)
			want := 1
			if fault == "identity" || fault == "project number" || fault == "name selector" || fault == "canceled" {
				want = 0
			}
			if err == nil || len(raw) != 0 || calls != want || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe/retried network observation", err, calls)
			}
		})
	}
}

func TestGoogleSubnetParentCapability(t *testing.T) {
	target := googleOriginalNetworkTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "2001"}
	for _, fault := range []string{"host", "project", "name", "query", "conditional", "method", "body", "scheme", "fragment", "user", "host override"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://compute.googleapis.com"+target.path(), nil)
			switch fault {
			case "host":
				req.URL.Host = "other.invalid"
			case "project":
				req.URL.Path = strings.Replace(req.URL.Path, "example-project", "foreign-project", 1)
			case "name":
				req.URL.Path = strings.Replace(req.URL.Path, "2001", "example-network", 1)
			case "query":
				req.URL.RawQuery = "fields=name"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "method":
				req.Method = "DELETE"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "scheme":
				req.URL.Scheme = "http"
			case "fragment":
				req.URL.Fragment = "extra"
			case "user":
				req.URL, _ = req.URL.Parse("https://other@compute.googleapis.com" + target.path())
			case "host override":
				req.Host = "other.invalid"
			}
			transport := &googleOriginalNetworkHTTP{projection: googleSubnetParentProjection, target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}

func TestGoogleSubnetParentProjectionAdmission(t *testing.T) {
	target := googleOriginalNetworkTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "2001"}
	transport := &googleOriginalNetworkHTTP{target: target, projection: 255, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid projection dispatched"); return nil, nil })}
	req, _ := http.NewRequest("GET", "https://compute.googleapis.com"+target.path(), nil)
	if _, err := transport.RoundTrip(req); err == nil {
		t.Fatal("unknown projection accepted")
	}
	reader := &googleIdentityReader{}
	if _, err := reader.originalNetworkWithProjection(context.Background(), target, 255); err == nil {
		t.Fatal("unknown projection reached client")
	}
}

func TestGoogleSubnetParentBaseline(t *testing.T) {
	withoutIdentityReuse(t)
	for _, fault := range []string{"none", "late id", "late denied", "late cancel", "late project"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			c.evidenceTTL = 30 * time.Second
			c.reuseIdentities()
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			submission, _, _, parent := submittedSubnetFixture(t)
			_, prior, _ := subnetRouteDeltaFixture(t, true)
			routes := string(routeDeltaJSON(t, prior))
			scriptResponseSequence(t, sdk, "compute_routes_list", routes, routes)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", submission.target.Account), identityProjectFixture, 200)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			base, parents, nativeRoutes := r.base, 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && fault == "late project" && parents == 3 {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.URL.Path == "/compute/v1/projects/example-project/global/routes" {
					nativeRoutes++
					if req.URL.Query().Get("fields") != googleSubnetRoutesProjection || req.URL.Query().Get("filter") != fictionalRouteFilter {
						t.Fatal("wrong route scope")
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+routes+`}`, 200), nil
				}
				parents++
				if req.URL.Query().Get("fields") != submittedSubnetParentFields || req.URL.Path != "/compute/v1/projects/example-project/global/networks/2001" || req.Method != "GET" {
					t.Fatal("wrong numeric parent read")
				}
				raw, status := parent, 200
				if parents == 3 {
					switch fault {
					case "late id":
						raw = strings.Replace(raw, `"id":"2001"`, `"id":"2999"`, 1)
					case "late denied":
						raw = `{"error":{"message":"SYNTHETIC_SECRET"}}`
						status = 403
					case "late cancel":
						cancel()
					}
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c.googleIdentity = r
			got, err := c.observeSubnetRouteBaseline(ctx, submission.target)
			if fault == "none" {
				submission.dispatchedAt = fixedClock().Add(time.Second)
				if err != nil || !got.validFor(submission) || !got.validUntil.Equal(fixedClock().Add(30*time.Second)) {
					t.Fatal("missing original baseline", err)
				}
			} else if err == nil || !got.observedAt.IsZero() || len(got.parent) != 0 || len(got.routes) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("unsafe baseline accepted", err)
			}
			if parents != 3 {
				t.Fatal("parent brackets reused", parents)
			}
			routeReads := 0
			for _, call := range commandLog(t, sdk) {
				if strings.Contains(call, "networks describe") || strings.Contains(call, " create ") || strings.Contains(call, " delete ") {
					t.Fatal("legacy parent fallback or mutation")
				}
				if strings.Contains(call, "routes list") {
					routeReads++
				}
			}
			if routeReads != 0 || nativeRoutes != 2 {
				t.Fatal("route brackets reused", routeReads)
			}
		})
	}
}
