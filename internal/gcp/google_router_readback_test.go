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

func originalRouterReadbackFixture(t *testing.T) (routerSubmission, routerSubmissionWire, []byte) {
	t.Helper()
	target := routerTargetFixture(t)
	var body provisionedRouterBody
	if json.Unmarshal(target.Body, &body) != nil {
		t.Fatal("fixture body")
	}
	at := fixedClock().Add(-3 * time.Second)
	s := routerSubmission{target: target, routerID: "4001", routerName: body.Name, dispatchedAt: at}
	op := routerSubmissionWire{EndTime: at.Add(2 * time.Second)}
	nat, err := json.Marshal(natReadback{provisionedRouterNAT: body.NATs[0], Endpoints: []string{"ENDPOINT_TYPE_VM"}, EffectiveWait: 30})
	if err != nil {
		t.Fatal(err)
	}
	scope := "projects/example-project/regions/us-central1"
	raw, err := json.Marshal(provisionedRouterReadback{ID: s.routerID, Name: s.routerName, SelfLink: "https://www.googleapis.com/compute/v1/" + scope + "/routers/" + s.routerName, Created: at.Add(time.Second), Region: "https://www.googleapis.com/compute/v1/" + scope, Network: "https://www.googleapis.com/compute/v1/" + body.Network, Description: body.Description, NATs: []json.RawMessage{nat}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err = legacyProjectPolicyJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s, op, raw
}

func TestGoogleOriginalRouterSchemaAndCanonicalEvidence(t *testing.T) {
	for _, fault := range []string{"none", "empty repeated", "id", "region", "parent", "keys", "interfaces", "bgp", "extra NAT", "public range", "dynamic", "foreign subnet", "unknown", "unknown empty", "null", "duplicate", "malformed"} {
		t.Run(fault, func(t *testing.T) {
			s, op, good := originalRouterReadbackFixture(t)
			var value map[string]any
			if json.Unmarshal(good, &value) != nil {
				t.Fatal("fixture")
			}
			nat := value["nats"].([]any)[0].(map[string]any)
			switch fault {
			case "empty repeated":
				value["interfaces"] = []any{}
				value["bgpPeers"] = []any{}
				value["md5AuthenticationKeys"] = []any{}
				for _, name := range []string{"natIps", "drainNatIps", "rules", "nat64Subnetworks"} {
					nat[name] = []any{}
				}
				nat["subnetworks"].([]any)[0].(map[string]any)["secondaryIpRangeNames"] = []any{}
			case "id":
				value["id"] = "4999"
			case "region":
				value["region"] = "projects/example-project/regions/us-east1"
			case "parent":
				value["network"] = "projects/example-project/global/networks/foreign-network"
			case "keys":
				value["md5AuthenticationKeys"] = []any{map[string]any{"name": "example-key"}}
			case "interfaces":
				value["interfaces"] = []any{map[string]any{"name": "foreign-interface"}}
			case "bgp":
				value["bgp"] = map[string]any{"asn": 64512}
			case "extra NAT":
				value["nats"] = []any{nat, nat}
			case "public range":
				nat["sourceSubnetworkIpRangesToNat"] = "ALL_SUBNETWORKS_ALL_IP_RANGES"
			case "dynamic":
				nat["enableDynamicPortAllocation"] = true
			case "foreign subnet":
				nat["subnetworks"].([]any)[0].(map[string]any)["name"] = "foreign-subnet"
			case "unknown":
				nat["unknown"] = true
			case "unknown empty":
				nat["unknown"] = []any{}
			case "null":
				nat["rules"] = nil
			}
			data, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			raw := string(data)
			if fault == "duplicate" {
				raw = `{"id":"4001",` + raw[1:]
			}
			if fault == "malformed" {
				raw = "{"
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/routers/4001" || req.URL.Query().Get("fields") != googleOriginalRouterFields || len(req.URL.Query()) != 1 || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unsafe router request")
				}
				return inheritedRoleHTTPResponse(req, raw, 200), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			got, err := c.readOriginalRouter(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}, "4001")
			if calls != 1 {
				t.Fatal("router read retried", calls)
			}
			var canonical []byte
			if err == nil {
				canonical, err = matchProvisionedRouter(got, s, op)
			}
			if fault == "none" || fault == "empty repeated" {
				expected, e := matchProvisionedRouter(good, s, op)
				if err != nil || e != nil || !bytes.Equal(canonical, expected) {
					t.Fatal("canonical router changed", err, e)
				}
			} else if err == nil || len(canonical) != 0 {
				t.Fatal("unsafe router accepted")
			}
		})
	}
}

func TestGoogleOriginalRouterFailuresAndAdmission(t *testing.T) {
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
				id = "example-router"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readOriginalRouter(ctx, common, id)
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

func TestGoogleOriginalRouterCapability(t *testing.T) {
	target := googleOriginalRouterTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "5001", "us-central1"}
	for _, fault := range []string{"host", "project", "name", "query", "conditional", "method", "body", "scheme", "fragment", "user", "host override"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://compute.googleapis.com"+target.path(), nil)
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
			transport := &googleOriginalRouterHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}
