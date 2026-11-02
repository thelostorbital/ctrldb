// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

const teardownBucketFixture = `{"name":"example-restore","generation":"9007199254740993","metageneration":"4","projectNumber":"123456789","timeCreated":"2026-10-07T00:30:00.123456Z","softDeletePolicy":{"retentionDurationSeconds":"604800","effectiveTime":"2026-10-07T00:30:00Z"},"versioning":{"enabled":false},"futureField":"fictional"}`

func teardownBucketTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "bucket", Name: "example-restore"}
}

func teardownBucketReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storage.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/storage/v1/b/example-restore" || (len(req.URL.Query()) != 3 || req.URL.Query().Get("alt") != "json" || req.URL.Query().Get("prettyPrint") != "false" || req.URL.Query().Get("fields") != "id,name,projectNumber,generation,metageneration,timeCreated,location,softDeletePolicy,versioning") || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownBucketFullFreshObservation(t *testing.T) {
	r, calls := teardownBucketReaderFixture(t, teardownBucketFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownBucketTarget())
		var resource map[string]any
		if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &resource) != nil || resource["name"] != "example-restore" || resource["futureField"] != "fictional" {
			t.Fatal("full response changed", err)
		}
		got.Resource[0] = 0
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("cached or SDK read")
	}
}

func TestGoogleTeardownBucketOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownBucketReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownBucket(context.Background(), teardownBucketTarget())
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

func TestGoogleTeardownBucketInterruption(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "body", "foreign-account", "runtime", "selector"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			closed := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "storage.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if mode == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				res := inheritedRoleHTTPResponse(req, teardownBucketFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownBucketTarget()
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
				target.Name = "../foreign"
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
func TestGoogleTeardownBucketHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "generation", "soft-deleted", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownBucketHTTP{target: teardownBucketTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownBucketFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://storage.googleapis.com/storage/v1/b/example-restore?alt=json&prettyPrint=false&fields="+teardownBucketFields, nil)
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
				req.URL.Path = "/storage/v1/b/other-restore"
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "generation":
				req.URL.RawQuery += "&generation=1"
			case "soft-deleted":
				req.URL.RawQuery += "&softDeleted=true"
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

func TestGoogleTeardownBucketSDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/teardown_bucket_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Input        json.RawMessage
		Output       json.RawMessage
		Rejected     string
		StrictReject bool
		StderrReject bool
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 275 {
		t.Fatal("missing SDK fixture")
	}
	for i, tc := range cases {
		r, calls := teardownBucketReaderFixture(t, string(tc.Input), 200)
		got, err := r.teardownBucket(context.Background(), teardownBucketTarget())
		if tc.Rejected != "" || tc.StrictReject || tc.StderrReject {
			if err == nil || got.Exists || len(got.Resource) != 0 {
				t.Fatalf("case%d accepted malformed response", i)
			}
		} else {
			var fields any
			decoder := json.NewDecoder(bytes.NewReader(tc.Output))
			decoder.UseNumber()
			if decoder.Decode(&fields) != nil {
				t.Fatal("bad fixture")
			}
			want, _ := json.Marshal(fields)
			if err != nil || !got.Exists || string(got.Resource) != string(want) {
				t.Fatalf("case%d response mismatch: %v got%s want%s", i, err, got.Resource, want)
			}
		}
		if *calls != 1 {
			t.Fatal("unexpected dispatch count", i, *calls)
		}
	}
}

func TestGoogleTeardownBucketMalformedResponse(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"name":"a","name":"b"}`, teardownBucketFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownBucketReaderFixture(t, raw, 200)
		got, err := r.teardownBucket(context.Background(), teardownBucketTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed response accepted", err)
		}
	}
}

// Exercise the native metadata reader through the existing cleanup state machine.
// Object enumeration/deletion stays on its existing boundary for this slice.
func TestGoogleTeardownBucketIdentityAndMetageneration(t *testing.T) {
	for _, mode := range []string{"present", "absent", "recreated", "foreign", "missing-name", "missing-metageneration", "denied", "post-read-failure", "delete-failure", "changed-after-list", "new-metageneration"} {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			resource := review.Resources[5]
			model.objects = nil
			row := model.resources[tdKey("bucket", resource.Name)]
			resource.ID = "9007199254740993"
			row["generation"] = resource.ID
			if mode == "recreated" {
				row["generation"] = "9007199254740994"
			}
			if mode == "foreign" {
				row["name"] = "foreign-restore"
			}
			if mode == "missing-name" {
				delete(row, "name")
			}
			if mode == "missing-metageneration" {
				delete(row, "metageneration")
			}
			if mode == "delete-failure" {
				model.failRemove = resource.Step
			}
			ops := model.ops()
			remove := ops.remove
			ops.remove = func(step string, target teardownTarget) ([]byte, error) {
				want := "4"
				if mode == "new-metageneration" {
					want = "5"
				}
				if target.Kind != "bucket" || target.Name != resource.Name || target.Metageneration != want {
					t.Fatal("lost current bucket precondition", target)
				}
				return remove(step, target)
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "storage.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+resource.Name || (len(req.URL.Query()) != 3 || req.URL.Query().Get("alt") != "json" || req.URL.Query().Get("prettyPrint") != "false" || req.URL.Query().Get("fields") != "id,name,projectNumber,generation,metageneration,timeCreated,location,softDeletePolicy,versioning") {
					t.Fatal("unbound bucket read")
				}
				deadline, ok := req.Context().Deadline()
				if !ok || time.Until(deadline) > 20*time.Second {
					t.Fatal("unbounded bucket read")
				}
				if mode == "denied" || (mode == "post-read-failure" && calls > 2) {
					return inheritedRoleHTTPResponse(req, "{}", 403), nil
				}
				row, present := model.resources[tdKey("bucket", resource.Name)]
				if mode == "absent" || !present {
					return inheritedRoleHTTPResponse(req, "{}", 404), nil
				}
				if calls == 2 && mode == "changed-after-list" {
					row["generation"] = "9007199254740994"
				}
				if calls == 2 && mode == "new-metageneration" {
					row["metageneration"] = "5"
				}
				raw, _ := json.Marshal(row)
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			modelRead := ops.read
			ops.read = func(target teardownTarget) (teardownObservation, error) {
				if target.Kind == "bucket" {
					return c.teardownReader(context.Background(), runtime)(target)
				}
				return modelRead(target)
			}
			state, err := teardownResource(context.Background(), ops, teardownTarget{Account: review.Account, Project: review.Project}, resource, review.Resources)
			removes := strings.Count(strings.Join(model.log, "\n"), "remove:")
			switch mode {
			case "present", "new-metageneration":
				if err != nil || state != "deleted" || removes != 1 || calls != 4 {
					t.Fatal(state, err, removes, calls)
				}
			case "absent":
				if err != nil || state != "absent" || removes != 0 || calls != 2 {
					t.Fatal(state, err, removes, calls)
				}
			case "post-read-failure":
				if err == nil || removes != 1 || calls != 3 {
					t.Fatal("postchange failure accepted or redispatched", err, removes, calls)
				}
			case "delete-failure":
				if err == nil || removes != 1 || calls != 2 {
					t.Fatal("ambiguous deletion redispatched", err, removes, calls)
				}
			case "changed-after-list", "missing-metageneration":
				if err == nil || removes != 0 || calls != 2 {
					t.Fatal("unsafe deletion", err, removes, calls)
				}
			default:
				if err == nil || removes != 0 || calls != 1 || len(model.records) != 0 {
					t.Fatal("unsafe deletion", err, removes, calls)
				}
			}
			if len(commandLog(t, sdk)) != before {
				t.Fatal("legacy fallback")
			}
		})
	}
}
