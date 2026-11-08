// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const teardownTransferJobFixture = `{"name":"transferJobs/fixture-Job_1","projectId":"example-project","status":"ENABLED","creationTime":"2026-10-07T01:00:00Z","transferSpec":{"gcsDataSource":{"bucketName":"example-source"},"gcsDataSink":{"bucketName":"example-sink"},"transferOptions":{"deleteObjectsFromSourceAfterTransfer":false}},"futureField":"fictional"}`

func teardownTransferJobTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "transfer-job", Name: "transferJobs/fixture-Job_1"}
}

func teardownTransferJobReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storagetransfer.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/v1/transferJobs/fixture-Job_1" || req.URL.RawQuery != "alt=json&projectId=example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownTransferJobFullFreshObservation(t *testing.T) {
	r, calls := teardownTransferJobReaderFixture(t, teardownTransferJobFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownTransferJobTarget())
		var resource map[string]any
		if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &resource) != nil || resource["name"] != "transferJobs/fixture-Job_1" || resource["futureField"] != "fictional" {
			t.Fatal("full response changed", err)
		}
		got.Resource[0] = 0
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("cached or SDK read")
	}
}

func TestGoogleTeardownTransferJobOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownTransferJobReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownTransferJob(context.Background(), teardownTransferJobTarget())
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

func TestGoogleTeardownTransferJobInterruption(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "body", "foreign-account", "runtime", "selector"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			closed := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "storagetransfer.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if mode == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				res := inheritedRoleHTTPResponse(req, teardownTransferJobFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownTransferJobTarget()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "canceled":
				cancel()
			case "deadline":
				c.commandTimeout = 30 * time.Millisecond
			case "foreign-account":
				target.Account = "foreign@example.com"
			case "selector":
				target.Name = "transferJobs/../foreign"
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
func TestGoogleTeardownTransferJobHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "wrong-collection", "foreign-project", "projection", "duplicate-project", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownTransferJobHTTP{target: teardownTransferJobTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownTransferJobFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://storagetransfer.googleapis.com/v1/transferJobs/fixture-Job_1?%24alt=json%3Benum-encoding%3Dint&projectId=example-project", nil)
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
				req.URL.Path = "/v1/transferJobs/otherJob"
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "wrong-collection":
				req.URL.Path = "/v1/transferOperations/fixture"
			case "foreign-project":
				req.URL.RawQuery = "%24alt=json%3Benum-encoding%3Dint&projectId=foreign-project"
			case "projection":
				req.URL.RawQuery += "&fields=name"
			case "duplicate-project":
				req.URL.RawQuery += "&projectId=example-project"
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

func TestGoogleTeardownTransferJobSDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/teardown_transfer_job_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Input        json.RawMessage
		Output       json.RawMessage
		Rejected     string
		StrictReject bool
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 2954 {
		t.Fatal("missing SDK fixture")
	}
	for i, tc := range cases {
		r, calls := teardownTransferJobReaderFixture(t, string(tc.Input), 200)
		got, err := r.teardownTransferJob(context.Background(), teardownTransferJobTarget())
		if tc.Rejected != "" || tc.StrictReject {
			if err == nil || got.Exists || len(got.Resource) != 0 {
				t.Fatalf("case%d accepted malformed response", i)
			}
		} else {
			var gotValue, wantValue any
			if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &gotValue) != nil || decodeVersionJSON(tc.Output, &wantValue) != nil || !reflect.DeepEqual(gotValue, wantValue) {
				t.Fatalf("case%d response mismatch: %v got%s want%s", i, err, got.Resource, tc.Output)
			}
		}
		if *calls != 1 {
			t.Fatal("unexpected dispatch count", i, *calls)
		}
	}
}

func TestGoogleTeardownTransferJobMalformedResponse(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"name":"a","name":"b"}`, `{"Name":"transferJobs/fixture"}`, `{"schedule":{"startTimeOfDay":{"Hours":3}}}`, `{"description":"\ud800"}`, teardownTransferJobFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownTransferJobReaderFixture(t, raw, 200)
		got, err := r.teardownTransferJob(context.Background(), teardownTransferJobTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed response accepted", err)
		}
	}
}

func TestGoogleTeardownTransferJobIdentity(t *testing.T) {
	for _, mode := range []string{"present", "absent", "deleted", "numeric-deleted", "numeric-enabled", "offset-time", "changed-time", "foreign", "foreign-deleted", "missing-name", "missing-time", "denied", "post-read-failure", "delete-failure"} {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			resource := review.Resources[1]
			row := model.resources[tdKey("transfer-job", resource.Name)]
			switch mode {
			case "deleted", "foreign-deleted":
				row["status"] = "DELETED"
			case "numeric-deleted":
				row["status"] = 3
			case "numeric-enabled":
				row["status"] = 1
			case "offset-time":
				row["creationTime"] = "2026-10-07T06:30:00+05:30"
			case "changed-time":
				row["creationTime"] = "2026-10-07T01:00:01Z"
			case "missing-name":
				delete(row, "name")
			case "missing-time":
				delete(row, "creationTime")
			case "delete-failure":
				model.failRemove = resource.Step
			}
			if mode == "foreign" || mode == "foreign-deleted" {
				row["name"] = "transferJobs/foreign"
			}
			ops := model.ops()
			remove := ops.remove
			ops.remove = func(step string, target teardownTarget) ([]byte, error) {
				if target.Kind != "transfer-job" || target.Name != resource.Name || target.Project != review.Project {
					t.Fatal("mutation identity changed")
				}
				return remove(step, target)
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "storagetransfer.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/v1/"+resource.Name || req.URL.RawQuery != "alt=json&projectId=example-project" {
					t.Fatal("unbound job read")
				}
				if mode == "denied" || (mode == "post-read-failure" && calls > 1) {
					return inheritedRoleHTTPResponse(req, "{}", 403), nil
				}
				row, present := model.resources[tdKey("transfer-job", resource.Name)]
				if mode == "absent" || !present {
					return inheritedRoleHTTPResponse(req, "{}", 404), nil
				}
				raw, _ := json.Marshal(row)
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			ops.read = c.teardownReader(context.Background(), runtime)
			state, err := teardownResource(context.Background(), ops, teardownTarget{Account: review.Account, Project: review.Project}, resource, review.Resources)
			removes := strings.Count(strings.Join(model.log, "\n"), "remove:")
			switch mode {
			case "present", "numeric-enabled", "offset-time":
				if err != nil || state != "deleted" || removes != 1 || calls != 3 {
					t.Fatal(state, err, removes, calls)
				}
			case "absent", "deleted", "numeric-deleted":
				if err != nil || state != "absent" || removes != 0 || calls != 2 {
					t.Fatal(state, err, removes, calls)
				}
			case "post-read-failure":
				if err == nil || removes != 1 || calls != 2 {
					t.Fatal("postread failure retried", err, removes, calls)
				}
			case "delete-failure":
				if err == nil || removes != 1 || calls != 1 {
					t.Fatal("ambiguous mutation retried", err, removes, calls)
				}
			default:
				if err == nil || removes != 0 || calls != 1 || len(model.records) != 0 {
					t.Fatal("unsafe mutation", err, removes, calls)
				}
			}
			if len(commandLog(t, sdk)) != before {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleTeardownTransferJobNameBoundary(t *testing.T) {
	for _, name := range []string{"transferJobs/12345", "transferJobs/fixture-Job_1", "transferJobs/OPI-example", "transferJobs/a._~b", "transferJobs/" + strings.Repeat("a", 115)} {
		target := teardownTransferJobTarget()
		target.Name = name
		if !validGoogleTeardownTransferJobTarget(target) {
			t.Fatal("valid recorded provider name rejected")
		}
	}
	for _, name := range []string{"transferJobs/", "transferJobs/..", "transferJobs/a/b", "transferJobs/a?projectId=other", "transferJobs/a#fragment", "transferJobs/a%2fb", "transferJobs/end-", "transferJobs/end.", "transferJobs/" + strings.Repeat("a", 116)} {
		r, calls := teardownTransferJobReaderFixture(t, teardownTransferJobFixture, 200)
		target := teardownTransferJobTarget()
		target.Name = name
		got, err := r.teardownTransferJob(context.Background(), target)
		if err == nil || got.Exists || *calls != 0 {
			t.Fatal("invalid selector dispatched")
		}
	}
}

func TestGoogleTeardownTransferJobExpandedBound(t *testing.T) {
	raw := `{"future":"` + strings.Repeat("雪", int(readStdoutLimit)/6) + `"}`
	r, calls := teardownTransferJobReaderFixture(t, raw, 200)
	got, err := r.teardownTransferJob(context.Background(), teardownTransferJobTarget())
	if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
		t.Fatal("expanded job exceeded legacy stdout bound")
	}
}
