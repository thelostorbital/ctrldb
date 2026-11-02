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

const teardownSecretFixture = `{"name":"projects/example-project/secrets/fixture-secret","createTime":"2026-10-07T00:30:00.123456789Z","etag":"\"quoted-tag\"","versionAliases":{"stable":"9007199254740993"},"replication":{"automatic":{}},"futureField":"fictional"}`

func teardownSecretTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "secret", Name: "projects/example-project/secrets/fixture-secret"}
}

func teardownSecretReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "secretmanager.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/v1/projects/example-project/secrets/fixture-secret" || req.URL.RawQuery != "alt=json&prettyPrint=false" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownSecretFullFreshObservation(t *testing.T) {
	r, calls := teardownSecretReaderFixture(t, teardownSecretFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownSecretTarget())
		var resource map[string]any
		if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &resource) != nil || resource["name"] != "projects/example-project/secrets/fixture-secret" || resource["futureField"] != "fictional" {
			t.Fatal("full response changed", err)
		}
		got.Resource[0] = 0
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("cached or SDK read")
	}
}

func TestGoogleTeardownSecretOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownSecretReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownSecret(context.Background(), teardownSecretTarget())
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

func TestGoogleTeardownSecretInterruption(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "body", "foreign-account", "runtime", "selector"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			closed := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "secretmanager.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if mode == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				res := inheritedRoleHTTPResponse(req, teardownSecretFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownSecretTarget()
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
				target.Name = "projects/foreign-project/secrets/fixture-secret"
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
func TestGoogleTeardownSecretHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "project-path", "payload-access", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownSecretHTTP{target: teardownSecretTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownSecretFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://secretmanager.googleapis.com/v1/projects/example-project/secrets/fixture-secret?alt=json&prettyPrint=false", nil)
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
				req.URL.Path = "/v1/projects/example-project/secrets/other-secret"
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "project-path":
				req.URL.Path = "/v1/projects/foreign-project/secrets/fixture-secret"
			case "payload-access":
				req.URL.Path += "/versions/1:access"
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

func TestGoogleTeardownSecretSDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/teardown_secret_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Input        json.RawMessage
		Output       json.RawMessage
		Rejected     string
		StrictReject bool
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 465 {
		t.Fatal("missing SDK fixture")
	}
	for i, tc := range cases {
		r, calls := teardownSecretReaderFixture(t, string(tc.Input), 200)
		got, err := r.teardownSecret(context.Background(), teardownSecretTarget())
		if tc.Rejected != "" || tc.StrictReject {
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

func TestGoogleTeardownSecretIdentityAndEtag(t *testing.T) {
	for _, mode := range []string{"present", "absent", "recreated", "foreign", "missing-name", "missing-etag", "denied", "post-read-failure", "delete-failure"} {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			resource := review.Resources[6]
			row := model.resources[tdKey("secret", resource.Name)]
			row["etag"] = `"quoted-tag"`
			if mode == "recreated" {
				row["createTime"] = "2026-10-08T00:30:00Z"
			}
			if mode == "foreign" {
				row["name"] = "projects/example-project/secrets/foreign-secret"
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
				if target.Name != resource.Name || target.Etag != `"quoted-tag"` {
					t.Fatal("deletion lost name or etag", target)
				}
				return remove(step, target)
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "secretmanager.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/v1/"+resource.Name || req.URL.RawQuery != "alt=json&prettyPrint=false" {
					t.Fatal("unbound role read")
				}
				if mode == "denied" || (mode == "post-read-failure" && calls > 1) {
					return inheritedRoleHTTPResponse(req, "{}", 403), nil
				}
				row, present := model.resources[tdKey("secret", resource.Name)]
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
			case "absent":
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

func TestGoogleTeardownSecretMalformedResponse(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"name":"a","name":"b"}`, teardownSecretFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownSecretReaderFixture(t, raw, 200)
		got, err := r.teardownSecret(context.Background(), teardownSecretTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed response accepted", err)
		}
	}
}

func TestGoogleTeardownSecretProjectAliases(t *testing.T) {
	for _, project := range []string{"example-project", "123456789", "987654321", "foreign-project"} {
		t.Run(project, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			target := teardownSecretTarget()
			target.Name = "projects/" + project + "/secrets/fixture-secret"
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "secretmanager.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				deadline, ok := req.Context().Deadline()
				if !ok || time.Until(deadline) > 20*time.Second || req.URL.Path != "/v1/"+target.Name {
					t.Fatal("identity or deadline unbound")
				}
				return inheritedRoleHTTPResponse(req, teardownSecretFixture, 200), nil
			})
			got, err := r.teardownSecret(context.Background(), target)
			if project == "example-project" || project == "123456789" {
				if err != nil || !got.Exists || calls != 1 {
					t.Fatal("valid project alias refused", err, calls)
				}
			} else if err == nil || calls != 0 {
				t.Fatal("foreign project dispatched", err, calls)
			}
		})
	}
}
