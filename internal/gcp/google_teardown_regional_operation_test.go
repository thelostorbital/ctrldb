// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const teardownRegionalOperationFixture = `{"id":"9007199254740993","name":"operation-example","targetId":"9007199254740995","status":"FUTURE","futureField":"fictional"}`

func teardownRegionalOperationTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "compute-operation", ScopeKind: "region", Scope: "asia-south1", Name: "operation-example"}
}

func teardownRegionalOperationReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/compute/v1/projects/example-project/regions/asia-south1/operations/operation-example" || req.URL.RawQuery != "" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownRegionalOperationFullFreshObservation(t *testing.T) {
	r, calls := teardownRegionalOperationReaderFixture(t, teardownRegionalOperationFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownRegionalOperationTarget())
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

func TestGoogleTeardownRegionalOperationOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownRegionalOperationReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownRegionalOperation(context.Background(), teardownRegionalOperationTarget())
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

func TestGoogleTeardownRegionalOperationInterruption(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "body", "foreign-account", "runtime", "zone"} {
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
				res := inheritedRoleHTTPResponse(req, teardownRegionalOperationFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownRegionalOperationTarget()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "canceled":
				cancel()
			case "deadline":
				c.commandTimeout = 30 * time.Millisecond
			case "foreign-account":
				target.Account = "foreign@example.com"
			case "zone":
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

func TestGoogleTeardownRegionalOperationHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "zone", "repeat", "traversal", "encoded", "scope-kind", "other-region"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownRegionalOperationHTTP{target: teardownRegionalOperationTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownRegionalOperationFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/regions/asia-south1/operations/operation-example", nil)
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
				req.URL.Path = "/compute/v1/projects/example-project/regions/asia-south1/operations/operation-foreign"
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "zone":
				req.URL.Path = "/compute/v1/projects/example-project/zones/us-central1-a/operations/operation-example"
			case "traversal":
				transport.target.Name = ".."
				req.URL.Path = "/compute/v1/projects/example-project/regions/asia-south1/operations/.."
			case "encoded":
				transport.target.Name = "%2e%2e"
				req.URL.Path = "/compute/v1/projects/example-project/regions/asia-south1/operations/%2e%2e"
			case "other-region":
				req.URL.Path = "/compute/v1/projects/example-project/regions/europe-west1/operations/operation-example"
			case "scope-kind":
				transport.target.ScopeKind = "zone"
				transport.target.Scope = "asia-south1-a"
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

// Expected values were captured from the pinned SDK independently of this Go
// normalizer. Use JSON numbers to keep the comparison lossless.
func TestGoogleTeardownRegionalOperationSDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/teardown_operation_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Name     string
		Input    json.RawMessage
		Accepted bool
		Output   json.RawMessage
	}
	if err = json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		t.Run(row.Name, func(t *testing.T) {
			r, calls := teardownRegionalOperationReaderFixture(t, string(row.Input), 200)
			got, err := r.teardownRegionalOperation(context.Background(), teardownRegionalOperationTarget())
			if *calls != 1 {
				t.Fatal("retry", *calls)
			}
			if !row.Accepted {
				if err == nil || got.Exists || len(got.Resource) != 0 {
					t.Fatal("SDK rejection lost")
				}
				return
			}
			if err != nil || !got.Exists {
				t.Fatal("SDK acceptance lost", err)
			}
			decode := func(raw []byte) any {
				d := json.NewDecoder(bytes.NewReader(raw))
				d.UseNumber()
				var v any
				if err := d.Decode(&v); err != nil {
					t.Fatal(err)
				}
				var canonical func(any) any
				canonical = func(value any) any {
					switch x := value.(type) {
					case json.Number:
						n, ok := new(big.Rat).SetString(x.String())
						if !ok {
							t.Fatal("invalid fixture number")
						}
						return struct{ Number string }{n.RatString()}
					case map[string]any:
						for k, v := range x {
							x[k] = canonical(v)
						}
					case []any:
						for i, v := range x {
							x[i] = canonical(v)
						}
					}
					return value
				}
				return canonical(v)
			}
			if !reflect.DeepEqual(decode(got.Resource), decode(row.Output)) {
				t.Fatal("SDK representation changed", string(got.Resource), string(row.Output))
			}
		})
	}
}

func TestGoogleTeardownRegionalOperationMalformed(t *testing.T) {
	for _, raw := range []string{`{}`, `null`, `[]`, `{"name":"operation-example","name":"operation-other"}`, `{"name":"operation-example","status":true}`, `{"name":"operation-example","progress":1.5}`, `{"name":"operation-example","error":[]}`, `{"name":"operation-example","warnings":[null]}`, teardownRegionalOperationFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownRegionalOperationReaderFixture(t, raw, 200)
		got, err := r.teardownRegionalOperation(context.Background(), teardownRegionalOperationTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed accepted", err)
		}
	}
}

func TestGoogleTeardownRegionalOperationPolling(t *testing.T) {
	for _, mode := range []string{"done", "progress", "null-error", "empty-error", "empty-errors", "provider-error", "foreign-name", "absent", "denied", "canceled", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.URL.Path != "/compute/v1/projects/example-project/regions/asia-south1/operations/operation-example" || req.URL.RawQuery != "" || req.Method != "GET" {
					t.Fatal("unsafe polling request")
				}
				status := 200
				raw := `{"name":"operation-example","status":"DONE"}`
				switch mode {
				case "progress":
					if calls == 1 {
						raw = `{"name":"operation-example","status":"RUNNING"}`
					}
				case "deadline":
					raw = `{"name":"operation-example","status":"RUNNING"}`
				case "null-error":
					raw = `{"name":"operation-example","status":"DONE","error":null}`
				case "empty-error":
					raw = `{"name":"operation-example","status":"DONE","error":{}}`
				case "empty-errors":
					raw = `{"name":"operation-example","status":"DONE","error":{"errors":[]}}`
				case "provider-error":
					raw = `{"name":"operation-example","status":"DONE","error":{"errors":[{"code":"FAILED","message":"fictional"}]}}`
				case "foreign-name":
					raw = `{"name":"operation-foreign","status":"DONE"}`
				case "absent":
					status = 404
				case "denied":
					status = 403
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			now := time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)
			waits := 0
			ops := teardownOperations{read: c.teardownReader(ctx, runtime), now: func() time.Time { return now }, wait: func(ctx context.Context, _ time.Duration) error {
				waits++
				now = now.Add(teardownOperationT)
				return ctx.Err()
			}}
			target := teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "compute-router", Scope: "asia-south1", Name: "9007199254740993"}
			err := teardownComputeOperation(ctx, ops, target, target, []byte(`{"name":"operation-example","targetId":"9007199254740993"}`))
			success := mode == "done" || mode == "progress" || mode == "null-error"
			if success != (err == nil) {
				t.Fatal("polling result", mode, err)
			}
			want := 1
			if mode == "progress" || mode == "deadline" {
				want = 2
			}
			if mode == "canceled" {
				want = 0
			}
			if calls != want || len(commandLog(t, sdk)) != before {
				t.Fatal("retry or fallback", calls, want)
			}
			if (mode == "progress" || mode == "deadline") && waits != 1 {
				t.Fatal("domain polling changed", waits)
			}
		})
	}
}

func TestGoogleTeardownRegionalOperationOpaqueSelector(t *testing.T) {
	for _, name := range []string{"9007199254740993", "operation-" + strings.Repeat("a", 100)} {
		r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		base := r.base
		calls := 0
		r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host != "compute.googleapis.com" {
				return base.RoundTrip(req)
			}
			calls++
			if req.Method != "GET" || req.URL.EscapedPath() != "/compute/v1/projects/example-project/regions/asia-south1/operations/"+name || req.URL.RawQuery != "" {
				t.Fatal("selector changed")
			}
			return inheritedRoleHTTPResponse(req, `{"name":"`+name+`","status":"DONE"}`, 200), nil
		})
		target := teardownRegionalOperationTarget()
		target.Name = name
		got, err := r.teardownRegionalOperation(context.Background(), target)
		if err != nil || !got.Exists || calls != 1 {
			t.Fatal("safe selector rejected", err)
		}
	}
}

func TestGoogleTeardownRegionalOperationRecordedRegion(t *testing.T) {
	for _, region := range []string{"europe-west1", "us-central1", "australia-southeast1"} {
		r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		base := r.base
		calls := 0
		r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host != "compute.googleapis.com" {
				return base.RoundTrip(req)
			}
			calls++
			if req.Method != "GET" || req.URL.EscapedPath() != "/compute/v1/projects/example-project/regions/"+region+"/operations/operation-example" || req.URL.RawQuery != "" {
				t.Fatal("recorded region changed")
			}
			return inheritedRoleHTTPResponse(req, `{"name":"operation-example","status":"DONE","region":"https://www.googleapis.com/compute/v1/projects/example-project/regions/`+region+`"}`, 200), nil
		})
		target := teardownRegionalOperationTarget()
		target.Scope = region
		got, err := r.teardownRegionalOperation(context.Background(), target)
		if err != nil || !got.Exists || calls != 1 || !strings.Contains(string(got.Resource), "/regions/"+region) {
			t.Fatal("recorded region lost", err)
		}
	}
}
