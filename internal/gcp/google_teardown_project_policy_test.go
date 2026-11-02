// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const teardownProjectPolicyFixture = `{"version":3,"etag":"+/8=","bindings":[{"role":"roles/viewer","members":["user:reader@example.invalid"],"condition":{"expression":"true","title":"fixture"}}],"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ","exemptedMembers":["user:auditor@example.invalid"]}]}],"futureField":"fictional"}`

func teardownProjectPolicyTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "project-policy", Name: "example-project"}
}

func teardownProjectPolicyReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if !strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "POST" || req.URL.EscapedPath() != "/v1/projects/example-project:getIamPolicy" || req.URL.RawQuery != "alt=json&prettyPrint=false" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		body, err := io.ReadAll(req.Body)
		if err != nil || strings.TrimSpace(string(body)) != `{"options":{"requestedPolicyVersion":3}}` {
			t.Fatal("policy version changed")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownProjectPolicyFullFreshObservation(t *testing.T) {
	r, calls := teardownProjectPolicyReaderFixture(t, teardownProjectPolicyFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownProjectPolicyTarget())
		var resource map[string]any
		if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &resource) != nil || resource["version"] != json.Number("3") || resource["futureField"] != "fictional" {
			t.Fatal("full response changed", err)
		}
		got.Resource[0] = 0
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("cached or SDK read")
	}
}

func TestGoogleTeardownProjectPolicyOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownProjectPolicyReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownProjectPolicy(context.Background(), teardownProjectPolicyTarget())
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

func TestGoogleTeardownProjectPolicyInterruption(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "body", "foreign-account", "runtime", "selector"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			closed := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if !strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
					return base.RoundTrip(req)
				}
				calls++
				if mode == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				res := inheritedRoleHTTPResponse(req, teardownProjectPolicyFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownProjectPolicyTarget()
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
func TestGoogleTeardownProjectPolicyHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "project-path", "missing-version", "wrong-version", "duplicate-version", "set-policy", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownProjectPolicyHTTP{target: teardownProjectPolicyTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownProjectPolicyFixture, 200), nil
			})}
			req, err := http.NewRequest("POST", "https://cloudresourcemanager.googleapis.com/v1/projects/example-project:getIamPolicy?alt=json&prettyPrint=false", strings.NewReader(`{"options":{"requestedPolicyVersion":3}}`))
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
			case "missing-version":
				req.Body = io.NopCloser(strings.NewReader(`{}`))
			case "wrong-version":
				req.Body = io.NopCloser(strings.NewReader(`{"options":{"requestedPolicyVersion":1}}`))
			case "duplicate-version":
				req.Body = io.NopCloser(strings.NewReader(`{"options":{"requestedPolicyVersion":3,"requestedPolicyVersion":1}}`))
			case "set-policy":
				req.URL.Path = "/v1/projects/example-project:setIamPolicy"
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

func TestGoogleTeardownProjectPolicySDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/teardown_project_policy_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Input        json.RawMessage
		Output       json.RawMessage
		Rejected     string
		StrictReject bool
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 403 {
		t.Fatal("missing SDK fixture")
	}
	for i, tc := range cases {
		r, calls := teardownProjectPolicyReaderFixture(t, string(tc.Input), 200)
		got, err := r.teardownProjectPolicy(context.Background(), teardownProjectPolicyTarget())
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

func TestGoogleTeardownProjectPolicyMalformedResponse(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"version":3,"version":1}`, `{"Version":3}`, `{"bindings":[{"Role":"roles/viewer"}]}`, `{"bindings":[{"role":"\ud800"}]}`, teardownProjectPolicyFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownProjectPolicyReaderFixture(t, raw, 200)
		got, err := r.teardownProjectPolicy(context.Background(), teardownProjectPolicyTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed response accepted", err)
		}
	}
}

func TestGoogleTeardownProjectPolicyPreservesUnrelatedPolicy(t *testing.T) {
	for _, mode := range []string{"present", "absent-member", "missing-etag", "wrong-version", "denied", "post-read-failure", "delete-failure"} {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			resource := review.Resources[3]
			if resource.Kind != "project-binding" {
				t.Fatal("fixture resource changed")
			}
			row := model.resources[tdKey("project-policy", review.Project)]
			row["etag"] = "+/8="
			audit := []any{map[string]any{"service": "allServices", "auditLogConfigs": []any{map[string]any{"logType": "DATA_READ", "exemptedMembers": []any{"user:auditor@example.invalid"}}}}}
			row["auditConfigs"] = audit
			row["future"] = map[string]any{"value": "preserved"}
			bindings := row["bindings"].([]any)
			binding := bindings[1].(map[string]any)
			binding["condition"] = map[string]any{"expression": "true", "title": "fixture", "location": "fictional"}
			binding["members"] = append(binding["members"].([]any), "user:other@example.invalid")
			if mode == "absent-member" {
				binding["members"] = []any{"user:other@example.invalid"}
			}
			if mode == "missing-etag" {
				delete(row, "etag")
			}
			if mode == "wrong-version" {
				row["version"] = 1
			}
			if mode == "delete-failure" {
				model.failRemove = resource.Step
			}
			ops := model.ops()
			remove := ops.remove
			ops.remove = func(step string, target teardownTarget) ([]byte, error) {
				var actual map[string]any
				if target.Kind != "project-binding" || target.Name != review.Project || json.Unmarshal(target.Body, &actual) != nil || actual["etag"] != "-_8=" || actual["version"] != float64(3) || !reflect.DeepEqual(actual["auditConfigs"], audit) || !reflect.DeepEqual(actual["future"], row["future"]) {
					t.Fatal("policy fields lost")
				}
				got := actual["bindings"].([]any)
				first := got[1].(map[string]any)
				if !reflect.DeepEqual(first["members"], []any{"user:other@example.invalid"}) || !reflect.DeepEqual(first["condition"], binding["condition"]) || !reflect.DeepEqual(got[0], bindings[0]) {
					t.Fatal("unrelated binding changed")
				}
				return remove(step, target)
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if !strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
					return base.RoundTrip(req)
				}
				calls++
				if mode == "denied" || (mode == "post-read-failure" && calls > 1) {
					return inheritedRoleHTTPResponse(req, "{}", 403), nil
				}
				raw, _ := json.Marshal(model.resources[tdKey("project-policy", review.Project)])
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
			case "absent-member":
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

func TestGoogleTeardownProjectPolicyExpandedBound(t *testing.T) {
	raw := `{"future":"` + strings.Repeat("雪", int(readStdoutLimit)/6) + `"}`
	r, calls := teardownProjectPolicyReaderFixture(t, raw, 200)
	got, err := r.teardownProjectPolicy(context.Background(), teardownProjectPolicyTarget())
	if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
		t.Fatal("expanded policy exceeded legacy stdout bound")
	}
}
