// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleRouterNATInfoFailuresAndAdmission(t *testing.T) {
	for _, fault := range []string{"403", "404", "429", "503", "oversized", "identity", "project number", "name selector", "region", "deadline", "canceled"} {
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
					code, body = 200, strings.Repeat(" ", (128<<10)+1)
				}
				return inheritedRoleHTTPResponse(req, body, code), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: 100 * time.Millisecond, clock: fixedClock}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
			id := "5001"
			if fault == "project number" {
				common.projectNumber = "987654321"
			}
			if fault == "region" {
				common.region = "../foreign"
			}
			if fault == "name selector" {
				id = "example-router"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readRouterNATInfo(ctx, common, id)
			want := 1
			if fault == "identity" || fault == "project number" || fault == "name selector" || fault == "region" || fault == "canceled" {
				want = 0
			}
			if err == nil || len(raw) != 0 || calls != want || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe/retried router observation", err, calls)
			}
		})
	}
}

func TestGoogleRouterNATInfoCapability(t *testing.T) {
	target := googleOriginalRouterTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "5001", "us-central1"}
	for _, fault := range []string{"host", "project", "name", "query", "conditional", "method", "body", "scheme", "fragment", "user", "host override"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://compute.googleapis.com"+target.path()+"/getNatIpInfo", nil)
			switch fault {
			case "host":
				req.URL.Host = "other.invalid"
			case "project":
				req.URL.Path = strings.Replace(req.URL.Path, "example-project", "foreign-project", 1)
			case "name":
				req.URL.Path = strings.Replace(req.URL.Path, "5001", "example-router", 1)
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
			transport := &googleRouterNATInfoHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}

func TestGoogleRouterNATInfoCanonicalEvidence(t *testing.T) {
	good := `{"result":[{"natName":"example-nat","natIpInfoMappings":[{"natIp":"203.0.113.11","usage":"UNUSED","mode":"AUTO"}]}]}`
	for _, fault := range []string{"none", "empty mappings", "missing mappings", "empty result", "extra NAT", "private IP", "manual", "usage", "duplicate IP", "unknown", "unknown empty", "duplicate key", "malformed"} {
		t.Run(fault, func(t *testing.T) {
			body := good
			switch fault {
			case "empty mappings":
				body = `{"result":[{"natName":"example-nat","natIpInfoMappings":[]}]}`
			case "missing mappings":
				body = `{"result":[{"natName":"example-nat"}]}`
			case "empty result":
				body = `{"result":[]}`
			case "extra NAT":
				body = `{"result":[{"natName":"example-nat"},{"natName":"foreign-nat"}]}`
			case "private IP":
				body = strings.ReplaceAll(body, "203.0.113.11", "10.0.0.1")
			case "manual":
				body = strings.ReplaceAll(body, "AUTO", "MANUAL")
			case "usage":
				body = strings.ReplaceAll(body, "UNUSED", "UNKNOWN")
			case "duplicate IP":
				body = `{"result":[{"natName":"example-nat","natIpInfoMappings":[{"natIp":"203.0.113.11","usage":"UNUSED","mode":"AUTO"},{"natIp":"203.0.113.11","usage":"IN_USE","mode":"AUTO"}]}]}`
			case "unknown":
				body = `{"unknown":true,` + body[1:]
			case "unknown empty":
				body = strings.Replace(body, `"natName":`, `"unknown":[],"natName":`, 1)
			case "duplicate key":
				body = `{"result":[],` + body[1:]
			case "malformed":
				body = "{"
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/routers/5001/getNatIpInfo" || req.URL.RawQuery != "" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("filtered/unscoped NAT read")
				}
				return inheritedRoleHTTPResponse(req, body, 200), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			raw, err := c.readRouterNATInfo(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}, "5001")
			var canonical []byte
			if err == nil {
				canonical, err = parseRouterNATIPs(raw, "example-nat")
			}
			if fault == "none" || fault == "empty mappings" || fault == "missing mappings" {
				expected := good
				if fault != "none" {
					expected = `{"result":[{"natName":"example-nat"}]}`
				}
				want, e := parseRouterNATIPs([]byte(expected), "example-nat")
				if err != nil || e != nil || !bytes.Equal(canonical, want) {
					t.Fatal("canonical NAT evidence changed", err, e)
				}
			} else if err == nil {
				t.Fatal("unsafe NAT inventory accepted")
			}
			if calls != 1 {
				t.Fatal("NAT read retried", calls)
			}
		})
	}
}

// Live attempt 156: a recorded NAT without allocated addresses must re-parse to
// the same canonical bytes (an empty list); a null provider value stays refused.
func TestRouterNATIPsCanonicalRecordReparses(t *testing.T) {
	for _, raw := range []string{`{"result":[{"natName":"example-nat"}]}`, `{"result":[{"natName":"example-nat","natIpInfoMappings":[{"natIp":"34.1.2.3","usage":"IN_USE","mode":"AUTO"}]}]}`} {
		first, err := parseRouterNATIPs([]byte(raw), "example-nat")
		if err != nil {
			t.Fatal(err)
		}
		again, err := parseRouterNATIPs(first, "example-nat")
		if err != nil || !bytes.Equal(first, again) {
			t.Fatal("recorded NAT evidence does not re-parse", string(first), err)
		}
	}
	if _, err := parseRouterNATIPs([]byte(`{"result":[{"natName":null,"natIpInfoMappings":null}]}`), "example-nat"); err == nil {
		t.Fatal("null NAT name accepted")
	}
}
