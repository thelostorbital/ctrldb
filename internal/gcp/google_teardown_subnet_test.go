// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

const teardownSubnetFixture = `{"id":"9007199254740993","name":"example-subnet","enableFlowLogs":false,"logConfig":{"enable":false,"flowSampling":0.5},"secondaryIpRanges":[{"rangeName":"example-range","ipCidrRange":"10.1.0.0/24","future":"fictional"}],"futureField":"fictional"}`

func teardownSubnetTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "compute-subnetwork", Scope: "asia-south1", Name: "9007199254740993"}
}

func teardownSubnetReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/compute/v1/projects/example-project/regions/asia-south1/subnetworks/9007199254740993" || req.URL.RawQuery != "" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownSubnetFullFreshObservation(t *testing.T) {
	r, calls := teardownSubnetReaderFixture(t, teardownSubnetFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownSubnetTarget())
		var resource map[string]any
		if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &resource) != nil || resource["id"] != "9007199254740993" || resource["futureField"] != "fictional" || resource["enableFlowLogs"] != false {
			t.Fatal("full response changed", err)
		}
		got.Resource[0] = 0
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("cached or SDK read")
	}
}

func TestGoogleTeardownSubnetOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownSubnetReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownSubnet(context.Background(), teardownSubnetTarget())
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

func TestGoogleTeardownSubnetSDKProjection(t *testing.T) {
	pairs := [][2]string{
		{`{"id":9007199254740993,"name":"example-subnet","enableFlowLogs":false,"secondaryIpRanges":[],"purpose":"FUTURE","futureField":false}`, `{"id":"9007199254740993","name":"example-subnet","enableFlowLogs":false,"purpose":"FUTURE","futureField":false}`},
		{`{"id":"00124","name":"example-subnet","logConfig":null,"systemReservedInternalIpv6Ranges":[]}`, `{"id":"124","name":"example-subnet"}`},
		{`{"id":"124","name":"example-subnet","logConfig":{"enable":false,"flowSampling":0.5}}`, `{"id":"124","name":"example-subnet","logConfig":{"enable":false,"flowSampling":0.5}}`},
		{`{"id":"124","name":"example-subnet","logConfig":{"metadataFields":[]},"utilizationDetails":{"ipv4Utilizations":[]}}`, `{"id":"124","name":"example-subnet","logConfig":{},"utilizationDetails":{}}`},
	}
	for _, p := range pairs {
		r, calls := teardownSubnetReaderFixture(t, p[0], 200)
		got, err := r.teardownSubnet(context.Background(), teardownSubnetTarget())
		var actual, expected any
		if err != nil || !got.Exists || *calls != 1 || decodeVersionJSON(got.Resource, &actual) != nil || decodeVersionJSON([]byte(p[1]), &expected) != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatal("SDK semantics changed", err, string(got.Resource))
		}
	}
}

func TestGoogleTeardownSubnetRejectsMalformed(t *testing.T) {
	for _, raw := range []string{`{}`, `null`, `[]`, `{"id":"1","id":"2","name":"example-subnet"}`, `{"id":"18446744073709551616","name":"example-subnet"}`, `{"id":1.5,"name":"example-subnet"}`, `{"id":"1","name":"example-subnet","enableFlowLogs":"false"}`, `{"id":"1","name":"example-subnet","secondaryIpRanges":[null]}`, `{"id":"1","name":"example-subnet","systemReservedInternalIpv6Ranges":[null]}`, `{"id":"1","name":"example-subnet","logConfig":{"enable":"false"}}`, `{"id":"1","name":"example-subnet","logConfig":{"metadataFields":[null]}}`, `{"id":"1","name":"example-subnet","utilizationDetails":{"ipv4Utilizations":[null]}}`, teardownSubnetFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownSubnetReaderFixture(t, raw, 200)
		got, err := r.teardownSubnet(context.Background(), teardownSubnetTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed observation accepted", err, *calls)
		}
	}
}

func TestGoogleTeardownSubnetInterruption(t *testing.T) {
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
				res := inheritedRoleHTTPResponse(req, teardownSubnetFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownSubnetTarget()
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

func TestGoogleTeardownSubnetIdentityStopsDeletion(t *testing.T) {
	for _, mode := range []string{"present", "absent", "foreign", "denied"} {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			resource := review.Resources[8]
			resource.Kind = "compute-subnetwork"
			resource.Location = "asia-south1"
			model.resources[tdKey("compute-subnetwork", resource.ID)] = map[string]any{"id": resource.ID, "name": resource.Name}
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
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/asia-south1/subnetworks/7010" || req.URL.RawQuery != "" {
					t.Fatal("unsafe teardown read")
				}
				if mode == "denied" {
					return inheritedRoleHTTPResponse(req, "{}", 403), nil
				}
				row, exists := model.resources[tdKey("compute-subnetwork", "7010")]
				if mode == "absent" || !exists {
					return inheritedRoleHTTPResponse(req, "{}", 404), nil
				}
				raw, _ := json.Marshal(row)
				if mode == "foreign" {
					raw = bytes.ReplaceAll(raw, []byte("ctrldb-staging"), []byte("foreign-subnetwork"))
				}
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			ops.read = func(target teardownTarget) (teardownObservation, error) {
				if target.Kind == "compute-subnetwork" {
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

func TestGoogleTeardownSubnetHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "region", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownSubnetHTTP{target: teardownSubnetTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownSubnetFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/regions/asia-south1/subnetworks/9007199254740993", nil)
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
				req.URL.Path = "/compute/v1/projects/example-project/regions/asia-south1/subnetworks/example-subnetwork"
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "region":
				req.URL.Path = "/compute/v1/projects/example-project/regions/us-central1/subnetworks/9007199254740993"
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
