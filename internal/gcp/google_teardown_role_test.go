// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

const teardownRoleFixture = `{"name":"projects/example-project/roles/fixtureRole","deleted":false,"etag":"+/8=","stage":"FUTURE","includedPermissions":["iam.roles.get"],"futureField":"fictional"}`

func teardownRoleTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "iam-role", Name: "projects/example-project/roles/fixtureRole"}
}

func teardownRoleReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "iam.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/v1/projects/example-project/roles/fixtureRole" || req.URL.RawQuery != "alt=json&prettyPrint=false" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownRoleFullFreshObservation(t *testing.T) {
	r, calls := teardownRoleReaderFixture(t, teardownRoleFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownRoleTarget())
		var resource map[string]any
		if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &resource) != nil || resource["name"] != "projects/example-project/roles/fixtureRole" || resource["futureField"] != "fictional" {
			t.Fatal("full response changed", err)
		}
		got.Resource[0] = 0
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("cached or SDK read")
	}
}

func TestGoogleTeardownRoleOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownRoleReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownRole(context.Background(), teardownRoleTarget())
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

func TestGoogleTeardownRoleInterruption(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "body", "foreign-account", "runtime", "selector"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			closed := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "iam.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if mode == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				res := inheritedRoleHTTPResponse(req, teardownRoleFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownRoleTarget()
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
				target.Name = "projects/foreign-project/roles/fixtureRole"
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
func TestGoogleTeardownRoleHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "project-path", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownRoleHTTP{target: teardownRoleTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownRoleFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://iam.googleapis.com/v1/projects/example-project/roles/fixtureRole?alt=json&prettyPrint=false", nil)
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
				req.URL.Path = "/v1/projects/example-project/roles/otherRole"
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "project-path":
				req.URL.Path = "/v1/projects/foreign-project/roles/fixtureRole"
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

func TestGoogleTeardownRoleSDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/teardown_role_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Input        json.RawMessage
		Output       json.RawMessage
		Rejected     string
		StrictReject bool
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 127 {
		t.Fatal("missing SDK fixture")
	}
	for i, tc := range cases {
		r, calls := teardownRoleReaderFixture(t, string(tc.Input), 200)
		got, err := r.teardownRole(context.Background(), teardownRoleTarget())
		if tc.Rejected != "" || tc.StrictReject {
			if err == nil || got.Exists || len(got.Resource) != 0 {
				t.Fatalf("case%d accepted malformed response", i)
			}
		} else {
			var fields map[string]json.RawMessage
			if json.Unmarshal(tc.Output, &fields) != nil {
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

func TestGoogleTeardownRoleIdentityAndEtag(t *testing.T) {
	for _, mode := range []string{"present", "absent", "deleted", "foreign", "foreign-deleted", "missing-name", "missing-etag", "denied", "post-read-failure", "delete-failure"} {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			resource := review.Resources[4]
			row := model.resources[tdKey("iam-role", resource.Name)]
			row["etag"] = "+/8="
			if mode == "deleted" || mode == "foreign-deleted" {
				row["deleted"] = true
			}
			if mode == "foreign" || mode == "foreign-deleted" {
				row["name"] = "projects/example-project/roles/foreignRole"
			}
			if mode == "missing-name" {
				delete(row, "name")
			}
			if mode == "missing-etag" {
				delete(row, "etag")
			}
			if mode == "delete-failure" {
				model.failRemove = resource.Step
			}
			ops := model.ops()
			remove := ops.remove
			ops.remove = func(step string, target teardownTarget) ([]byte, error) {
				if target.Name != resource.Name || target.Etag != "-_8=" {
					t.Fatal("deletion lost name or etag", target)
				}
				return remove(step, target)
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "iam.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/v1/"+resource.Name || req.URL.RawQuery != "alt=json&prettyPrint=false" {
					t.Fatal("unbound role read")
				}
				if mode == "denied" || (mode == "post-read-failure" && calls > 1) {
					return inheritedRoleHTTPResponse(req, "{}", 403), nil
				}
				row, present := model.resources[tdKey("iam-role", resource.Name)]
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
			case "present":
				if err != nil || state != "deleted" || removes != 1 || calls != 3 {
					t.Fatal(state, err, removes, calls)
				}
			case "absent", "deleted":
				if err != nil || state != "absent" || removes != 0 || calls != 2 {
					t.Fatal(state, err, removes, calls)
				}
			case "post-read-failure":
				if err == nil || removes != 1 || calls != 2 {
					t.Fatal("postchange failure accepted or redispatched", err, removes, calls)
				}
			case "delete-failure":
				if err == nil || removes != 1 || calls != 1 {
					t.Fatal("ambiguous delete redispatched", err, removes, calls)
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

func TestGoogleTeardownRoleMalformedResponse(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"name":"a","name":"b"}`, teardownRoleFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownRoleReaderFixture(t, raw, 200)
		got, err := r.teardownRole(context.Background(), teardownRoleTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed response accepted", err)
		}
	}
}
