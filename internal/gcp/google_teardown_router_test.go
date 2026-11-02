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

const teardownRouterFixture = `{"id":"9007199254740993","name":"example-router","bgp":{"asn":64512},"nats":[{"name":"example-nat","type":"FUTURE","future":"fictional"}],"futureField":"fictional"}`

func teardownRouterTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "compute-router", Scope: "asia-south1", Name: "9007199254740993"}
}

func teardownRouterReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/compute/v1/projects/example-project/regions/asia-south1/routers/9007199254740993" || req.URL.RawQuery != "" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownRouterFullFreshObservation(t *testing.T) {
	r, calls := teardownRouterReaderFixture(t, teardownRouterFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownRouterTarget())
		var resource map[string]any
		if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &resource) != nil || resource["id"] != "9007199254740993" || resource["futureField"] != "fictional" {
			t.Fatal("full response changed", err)
		}
		got.Resource[0] = 0
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("cached or SDK read")
	}
}

func TestGoogleTeardownRouterOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownRouterReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownRouter(context.Background(), teardownRouterTarget())
		if status == 404 {
			if err != nil || got.Exists || string(got.Resource) != "null" {
				t.Fatal("404 lost", err)
			}
		} else if err == nil || got.Exists || len(got.Resource) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
			t.Fatal("failure accepted", status, err)
		}
		if *calls != 1 {
			t.Fatal("retried", status, *calls)
		}
	}
}

func TestGoogleTeardownRouterInterruption(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "body", "foreign-account", "runtime", "region"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			closed := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if mode == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				res := inheritedRoleHTTPResponse(req, teardownRouterFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownRouterTarget()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "canceled":
				cancel()
			case "deadline":
				c.commandTimeout = 30 * time.Millisecond
			case "foreign-account":
				target.Account = "foreign@example.com"
			case "region":
				target.Scope = "asia-south1-a"
			case "runtime":
				runtime.root += "-foreign"
			}
			got, err := c.teardownReader(ctx, runtime)(target)
			if err == nil || got.Exists || len(got.Resource) != 0 || len(commandLog(t, sdk)) != before {
				t.Fatal("failure accepted or fallback", err)
			}
			want := 0
			if mode == "deadline" || mode == "body" {
				want = 1
			}
			if calls != want {
				t.Fatal("bad dispatch count", calls, want)
			}
			if mode == "body" && !closed {
				t.Fatal("body leaked")
			}
		})
	}
}

func TestGoogleTeardownRouterIdentityStopsDeletion(t *testing.T) {
	for _, mode := range []string{"present", "absent", "foreign", "denied"} {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			resource := review.Resources[8]
			resource.Kind = "compute-router"
			resource.Location = "asia-south1"
			model.resources[tdKey("compute-router", resource.ID)] = map[string]any{"id": resource.ID, "name": resource.Name}
			ops := model.ops()
			oldRead := ops.read
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/asia-south1/routers/7010" || req.URL.RawQuery != "" {
					t.Fatal("unsafe teardown read")
				}
				if mode == "denied" {
					return inheritedRoleHTTPResponse(req, "{}", 403), nil
				}
				row, exists := model.resources[tdKey("compute-router", "7010")]
				if mode == "absent" || !exists {
					return inheritedRoleHTTPResponse(req, "{}", 404), nil
				}
				raw, _ := json.Marshal(row)
				if mode == "foreign" {
					raw = bytes.ReplaceAll(raw, []byte("ctrldb-staging"), []byte("foreign-router"))
				}
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			ops.read = func(target teardownTarget) (teardownObservation, error) {
				if target.Kind == "compute-router" {
					return c.teardownReader(context.Background(), runtime)(target)
				}
				return oldRead(target)
			}
			state, err := teardownResource(context.Background(), ops, teardownTarget{Account: review.Account, Project: review.Project}, resource, review.Resources[8:])
			removes := strings.Count(strings.Join(model.log, "\n"), "remove:")
			switch mode {
			case "present":
				if err != nil || state != "deleted" || removes != 1 || calls != 3 {
					t.Fatal("delete observation changed", state, err, calls, removes)
				}
			case "absent":
				if err != nil || state != "absent" || removes != 0 || calls != 2 {
					t.Fatal("absence changed", state, err, calls)
				}
			default:
				if err == nil || removes != 0 || len(model.records) != 0 || calls != 1 {
					t.Fatal("unsafe deletion admitted", state, err, calls)
				}
			}
			if len(commandLog(t, sdk)) != before {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleTeardownRouterHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "region", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownRouterHTTP{target: teardownRouterTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownRouterFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/regions/asia-south1/routers/9007199254740993", nil)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "method":
				req.Method = "DELETE"
			case "host":
				req.URL.Host = "foreign.example"
			case "query":
				req.URL.RawQuery = "fields=id"
			case "selector":
				req.URL.Path = "/compute/v1/projects/example-project/regions/asia-south1/routers/example-router"
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "region":
				req.URL.Path = "/compute/v1/projects/example-project/regions/us-central1/routers/9007199254740993"
			case "repeat":
				res, err := transport.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				if err = res.Body.Close(); err != nil {
					t.Fatal(err)
				}
			}
			got, err := transport.RoundTrip(req)
			want := 0
			if mode == "repeat" {
				want = 1
			}
			if err == nil || got != nil || calls != want {
				t.Fatal("unbound request dispatched", calls)
			}
		})
	}
}

func TestGoogleTeardownRouterRepeatedSDKCompatibility(t *testing.T) {
	paths := []string{"bgp.advertisedGroups", "bgp.advertisedIpRanges", "bgpPeers", "bgpPeers[].advertisedGroups", "bgpPeers[].advertisedIpRanges", "bgpPeers[].customLearnedIpRanges", "bgpPeers[].exportPolicies", "bgpPeers[].importPolicies", "interfaces", "md5AuthenticationKeys", "nats", "nats[].drainNatIps", "nats[].endpointTypes", "nats[].nat64Subnetworks", "nats[].natIps", "nats[].rules", "nats[].rules[].action.sourceNatActiveIps", "nats[].rules[].action.sourceNatActiveRanges", "nats[].rules[].action.sourceNatDrainIps", "nats[].rules[].action.sourceNatDrainRanges", "nats[].subnetworks", "nats[].subnetworks[].secondaryIpRangeNames", "nats[].subnetworks[].sourceIpRangesToNat"}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			for _, mode := range []string{"null-member", "empty", "null-list"} {
				object := map[string]any{"id": "18446744073709551615", "name": "example-router"}
				cursor := object
				parts := strings.Split(path, ".")
				for _, part := range parts[:len(parts)-1] {
					child := map[string]any{}
					key := strings.TrimSuffix(part, "[]")
					if strings.HasSuffix(part, "[]") {
						cursor[key] = []any{child}
					} else {
						cursor[key] = child
					}
					cursor = child
				}
				key := parts[len(parts)-1]
				switch mode {
				case "null-member":
					cursor[key] = []any{nil}
				case "empty":
					cursor[key] = []any{}
				case "null-list":
					cursor[key] = nil
				}
				raw, err := json.Marshal(object)
				if err != nil {
					t.Fatal(err)
				}
				r, calls := teardownRouterReaderFixture(t, string(raw), 200)
				got, err := r.teardownRouter(context.Background(), teardownRouterTarget())
				if *calls != 1 {
					t.Fatal("retry", *calls)
				}
				if mode == "null-member" {
					if err == nil || got.Exists || len(got.Resource) != 0 {
						t.Fatal("SDK rejection lost", path)
					}
					continue
				}
				delete(cursor, key)
				expected, _ := json.Marshal(object)
				if err != nil || !got.Exists || !bytes.Equal(got.Resource, expected) {
					t.Fatal("SDK omission changed", path, mode, err, string(got.Resource))
				}
			}
		})
	}
}

func TestGoogleTeardownRouterMalformedAndIdentity(t *testing.T) {
	for _, raw := range []string{`{}`, `null`, `[]`, `{"id":"1","id":"2","name":"example-router"}`, `{"id":"18446744073709551616","name":"example-router"}`, `{"id":1.5,"name":"example-router"}`, `{"id":"1","name":"example-router","bgp":{"asn":"wrong"}}`, `{"id":"1","name":"example-router","nats":{}}`, `{"id":"1","name":"example-router","nats":[{"rules":[{"action":[]}]}]}`, teardownRouterFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownRouterReaderFixture(t, raw, 200)
		got, err := r.teardownRouter(context.Background(), teardownRouterTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed accepted", err)
		}
	}
	for _, id := range []string{`9007199254740993`, `"00124"`} {
		r, _ := teardownRouterReaderFixture(t, `{"id":`+id+`,"name":"example-router","params":{"resourceManagerTags":{"tagKeys/123":"tagValues/456"}}}`, 200)
		got, err := r.teardownRouter(context.Background(), teardownRouterTarget())
		expected := "9007199254740993"
		if id == `"00124"` {
			expected = "124"
		}
		var value map[string]any
		if err != nil || json.Unmarshal(got.Resource, &value) != nil || value["id"] != expected || value["params"] == nil {
			t.Fatal("identity/map lost", err)
		}
	}
}
