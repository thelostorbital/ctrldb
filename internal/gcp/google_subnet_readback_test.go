// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleOriginalSubnetSchemaAndCanonicalEvidence(t *testing.T) {
	for _, fault := range []string{"none", "id", "name", "private", "missing private", "null", "unknown", "duplicate", "malformed", "region", "parent", "cidr", "flow logs", "secondary", "ipv6", "overlap"} {
		t.Run(fault, func(t *testing.T) {
			s, op, good, _ := submittedSubnetFixture(t)
			var wire subnetSubmissionWire
			if json.Unmarshal([]byte(op), &wire) != nil {
				t.Fatal("fixture")
			}
			raw := good
			switch fault {
			case "id":
				raw = strings.Replace(raw, `"id":"5001"`, `"id":"5999"`, 1)
			case "name":
				raw = strings.ReplaceAll(raw, s.subnetName, "foreign-network")
			case "private":
				raw = strings.Replace(raw, `"privateIpGoogleAccess":true`, `"privateIpGoogleAccess":false`, 1)
			case "missing private":
				raw = strings.Replace(raw, `"privateIpGoogleAccess":true,`, "", 1)
			case "null":
				raw = strings.Replace(raw, `"privateIpGoogleAccess":true`, `"privateIpGoogleAccess":null`, 1)
			case "unknown":
				raw = `{"unknown":true,` + raw[1:]
			case "duplicate":
				raw = `{"id":"5001",` + raw[1:]
			case "malformed":
				raw = "{"
			case "region":
				raw = strings.ReplaceAll(raw, "us-central1", "us-east1")
			case "parent":
				raw = strings.ReplaceAll(raw, "ctrldb-example-network", "foreign-network")
			case "cidr":
				raw = strings.ReplaceAll(raw, "10.40.0.0/24", "10.41.0.0/24")
			case "flow logs":
				raw = `{"logConfig":{"enable":true},` + raw[1:]
			case "secondary":
				raw = `{"secondaryIpRanges":[{"ipCidrRange":"10.44.0.0/24"}],` + raw[1:]
			case "ipv6":
				raw = `{"ipv6CidrRange":"2001:db8::/64",` + raw[1:]
			case "overlap":
				raw = `{"allowSubnetCidrRoutesOverlap":true,` + raw[1:]
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/subnetworks/5001" || req.URL.Query().Get("fields") != googleOriginalSubnetFields || len(req.URL.Query()) != 1 || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("wrong subnet request")
				}
				return inheritedRoleHTTPResponse(req, raw, 200), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			got, err := c.readOriginalSubnet(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}, "5001")
			if err != nil || calls != 1 {
				t.Fatal("adapter read failed", err, calls)
			}
			canonical, err := matchSubmittedSubnet(got, s, wire)
			if fault == "none" {
				expected, e := matchSubmittedSubnet([]byte(good), s, wire)
				if err != nil || e != nil || !bytes.Equal(canonical, expected) {
					t.Fatal("canonical subnet evidence changed", err)
				}
			} else if err == nil || len(canonical) != 0 {
				t.Fatal("unsafe schema accepted")
			}
		})
	}
}

func TestGoogleOriginalSubnetFailuresAndAdmission(t *testing.T) {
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
					code, body = 200, strings.Repeat(" ", int(readStdoutLimit)+1)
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
				id = "example-subnet"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readOriginalSubnet(ctx, common, id)
			want := 1
			if fault == "identity" || fault == "project number" || fault == "name selector" || fault == "region" || fault == "canceled" {
				want = 0
			}
			if err == nil || len(raw) != 0 || calls != want || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe/retried subnet observation", err, calls)
			}
		})
	}
}

func TestGoogleOriginalSubnetCapability(t *testing.T) {
	target := googleOriginalSubnetTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "5001", "us-central1"}
	for _, fault := range []string{"host", "project", "name", "query", "conditional", "method", "body", "scheme", "fragment", "user", "host override"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://compute.googleapis.com"+target.path(), nil)
			switch fault {
			case "host":
				req.URL.Host = "other.invalid"
			case "project":
				req.URL.Path = strings.Replace(req.URL.Path, "example-project", "foreign-project", 1)
			case "name":
				req.URL.Path = strings.Replace(req.URL.Path, "5001", "example-subnet", 1)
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
			transport := &googleOriginalSubnetHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}
