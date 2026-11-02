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

const teardownAddressFixture = `{"id":"9007199254740993","name":"example-address","address":"203.0.113.10","users":["https://www.googleapis.com/compute/v1/projects/example-project/regions/asia-south1/routers/example-router"],"status":"FUTURE","labels":{"purpose":"fictional"},"labelFingerprint":"-_8=","futureField":"fictional"}`

func teardownAddressTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "compute-address", Scope: "asia-south1", Name: "9007199254740993"}
}

func teardownAddressReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/compute/v1/projects/example-project/regions/asia-south1/addresses/9007199254740993" || req.URL.RawQuery != "" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownAddressFullFreshObservation(t *testing.T) {
	r, calls := teardownAddressReaderFixture(t, teardownAddressFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownAddressTarget())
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

func TestGoogleTeardownAddressOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownAddressReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownAddress(context.Background(), teardownAddressTarget())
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

func TestGoogleTeardownAddressInterruption(t *testing.T) {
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
				res := inheritedRoleHTTPResponse(req, teardownAddressFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownAddressTarget()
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

func TestGoogleTeardownAddressIdentityStopsDeletion(t *testing.T) {
	for _, mode := range []string{"present", "absent", "foreign", "denied"} {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			resource := review.Resources[8]
			resource.Kind = "compute-address"
			resource.Location = "asia-south1"
			model.resources[tdKey("compute-address", resource.ID)] = map[string]any{"id": resource.ID, "name": resource.Name}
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
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/asia-south1/addresses/7010" || req.URL.RawQuery != "" {
					t.Fatal("unsafe teardown read")
				}
				if mode == "denied" {
					return inheritedRoleHTTPResponse(req, "{}", 403), nil
				}
				row, exists := model.resources[tdKey("compute-address", "7010")]
				if mode == "absent" || !exists {
					return inheritedRoleHTTPResponse(req, "{}", 404), nil
				}
				raw, _ := json.Marshal(row)
				if mode == "foreign" {
					raw = bytes.ReplaceAll(raw, []byte("ctrldb-staging"), []byte("foreign-address"))
				}
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			ops.read = func(target teardownTarget) (teardownObservation, error) {
				if target.Kind == "compute-address" {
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

func TestGoogleTeardownAddressHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "region", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownAddressHTTP{target: teardownAddressTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownAddressFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/regions/asia-south1/addresses/9007199254740993", nil)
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
				req.URL.Path = "/compute/v1/projects/example-project/regions/asia-south1/addresses/example-address"
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "region":
				req.URL.Path = "/compute/v1/projects/example-project/regions/us-central1/addresses/9007199254740993"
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

func TestGoogleTeardownAddressSDKCompatibility(t *testing.T) {
	pairs := [][2]string{
		{`{"id":"1","name":"example-address","prefixLength":"9223372036854775808"}`, `{"id":"1","name":"example-address","prefixLength":9223372036854775808}`},
		{`{"id":9007199254740993,"name":"example-address","users":[],"prefixLength":"24","labelFingerprint":"+/8="}`, `{"id":"9007199254740993","labelFingerprint":"-_8=","name":"example-address","prefixLength":24}`},
		{`{"id":"00124","name":"example-address","users":null,"labels":null,"prefixLength":null,"labelFingerprint":null}`, `{"id":"124","name":"example-address"}`},
		{`{"id":"18446744073709551615","name":"example-address","labels":[],"labelFingerprint":""}`, `{"id":"18446744073709551615","labelFingerprint":"","name":"example-address"}`},
		{`{"id":"124","name":"example-address","labels":{"fictional":null},"prefixLength":0}`, `{"id":"124","labels":{"fictional":null},"name":"example-address","prefixLength":0}`},
	}
	for _, pair := range pairs {
		r, calls := teardownAddressReaderFixture(t, pair[0], 200)
		got, err := r.teardownAddress(context.Background(), teardownAddressTarget())
		if err != nil || !got.Exists || *calls != 1 || string(got.Resource) != pair[1] {
			t.Fatal("SDK normalization changed", err, string(got.Resource))
		}
	}
}

func TestGoogleTeardownAddressRejectsMalformed(t *testing.T) {
	for _, raw := range []string{`{}`, `null`, `[]`, `{"id":"1","id":"2","name":"example-address"}`, `{"id":"18446744073709551616","name":"example-address"}`, `{"id":1.5,"name":"example-address"}`, `{"id":"1","name":"example-address","users":[null]}`, `{"id":"1","name":"example-address","users":[1]}`, `{"id":"1","name":"example-address","users":{}}`, `{"id":"1","name":"example-address","prefixLength":24.0}`, `{"id":"1","name":"example-address","prefixLength":"not-an-integer"}`, `{"id":"1","name":"example-address","labels":{"x":1}}`, `{"id":"1","name":"example-address","labelFingerprint":"YWJjZA"}`, teardownAddressFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownAddressReaderFixture(t, raw, 200)
		got, err := r.teardownAddress(context.Background(), teardownAddressTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed accepted", err)
		}
	}
}
