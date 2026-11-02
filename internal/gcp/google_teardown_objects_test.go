// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

const teardownObjectsFixture = `{"items":[{"name":"café/雪/😀","generation":"9007199254740993","size":"4"}]}`

func teardownObjectsTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "objects", Name: "example-restore"}
}

func teardownObjectsReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storage.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/storage/v1/b/example-restore/o" || (len(req.URL.Query()) != 5 || req.URL.Query().Get("alt") != "json" || req.URL.Query().Get("prettyPrint") != "false" || req.URL.Query().Get("fields") != "items(name,generation,size),nextPageToken" || req.URL.Query().Get("versions") != "true" || req.URL.Query().Get("maxResults") != "1000") || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownObjectsFullFreshObservation(t *testing.T) {
	r, calls := teardownObjectsReaderFixture(t, teardownObjectsFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownObjectsTarget())
		var resource map[string]any
		if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &resource) != nil || resource["objects"] == nil {
			t.Fatal("full response changed", err)
		}
		got.Resource[0] = 0
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("cached or SDK read")
	}
}

func TestGoogleTeardownObjectsOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownObjectsReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownObjects(context.Background(), teardownObjectsTarget())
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

func TestGoogleTeardownObjectsInterruption(t *testing.T) {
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
				res := inheritedRoleHTTPResponse(req, teardownObjectsFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownObjectsTarget()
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
func TestGoogleTeardownObjectsHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "generation", "soft-deleted", "prefix", "live-only", "delimiter", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownObjectsHTTP{target: teardownObjectsTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownObjectsFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://storage.googleapis.com/storage/v1/b/example-restore/o?alt=json&prettyPrint=false&versions=true&maxResults=1000&fields="+teardownObjectsFields, nil)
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
			case "prefix":
				req.URL.RawQuery += "&prefix=partial/"
			case "live-only":
				req.URL.RawQuery = strings.Replace(req.URL.RawQuery, "versions=true", "versions=false", 1)
			case "delimiter":
				req.URL.RawQuery += "&delimiter=/"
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

func TestGoogleTeardownObjectsSDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/teardown_objects_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Input         json.RawMessage
		Output        json.RawMessage
		Rejected      string
		StrictReject  bool
		StderrReject  bool
		JournalJSON   string
		NextPageToken *string
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 130 {
		t.Fatal("missing SDK fixture")
	}
	for i, tc := range cases {
		r, calls := teardownObjectsCompatibilityReader(t, tc.Input)
		got, err := r.teardownObjects(context.Background(), teardownObjectsTarget())
		if tc.Rejected != "" || tc.StrictReject || tc.StderrReject {
			if err == nil || got.Exists || len(got.Resource) != 0 {
				t.Fatalf("case%d accepted malformed response", i)
			}
		} else {
			want := []byte(tc.JournalJSON)
			if err != nil || !got.Exists || string(got.Resource) != string(want) {
				t.Fatalf("case%d response mismatch: %v got%s want%s", i, err, got.Resource, want)
			}
		}
		wantCalls := 1
		if tc.NextPageToken != nil && *tc.NextPageToken != "" && tc.Rejected == "" && !tc.StrictReject {
			wantCalls = 2
		}
		if *calls != wantCalls {
			t.Fatal("unexpected dispatch count", i, *calls, wantCalls)
		}
	}
}

func TestGoogleTeardownObjectsMalformedResponse(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"name":"a","name":"b"}`, teardownObjectsFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownObjectsReaderFixture(t, raw, 200)
		got, err := r.teardownObjects(context.Background(), teardownObjectsTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed response accepted", err)
		}
	}
}

func teardownObjectsCompatibilityReader(t *testing.T, raw json.RawMessage) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	var input struct {
		NextPageToken string `json:"nextPageToken"`
	}
	_ = json.Unmarshal(raw, &input)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storage.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if *calls == 1 {
			if req.URL.Query().Get("pageToken") != "" {
				t.Fatal("unexpected first token")
			}
			return inheritedRoleHTTPResponse(req, string(raw), 200), nil
		}
		if *calls != 2 || input.NextPageToken == "" || req.URL.Query().Get("pageToken") != input.NextPageToken {
			t.Fatal("unbound continuation")
		}
		return inheritedRoleHTTPResponse(req, `{"items":[]}`, 200), nil
	})
	return r, calls
}

func TestGoogleTeardownObjectsPagination(t *testing.T) {
	for _, mode := range []string{"two-pages", "empty-page", "200-pages", "201-pages", "cycle", "later-denied", "later-404", "later-malformed", "cancel-later"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "storage.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				expected := ""
				if calls > 1 {
					expected = fmt.Sprint(calls - 1)
				}
				if req.URL.Query().Get("pageToken") != expected || req.URL.Query().Get("versions") != "true" || req.URL.Query().Get("maxResults") != "1000" {
					t.Fatal("pagination selection changed")
				}
				if calls == 2 {
					switch mode {
					case "later-denied":
						return inheritedRoleHTTPResponse(req, `{"error":{"message":"SYNTHETIC_SECRET"}}`, 403), nil
					case "later-404":
						return inheritedRoleHTTPResponse(req, "{}", 404), nil
					case "later-malformed":
						return inheritedRoleHTTPResponse(req, `{"items":[null]}`, 200), nil
					case "cancel-later":
						cancel()
						return inheritedRoleHTTPResponse(req, teardownObjectsFixture, 200), nil
					}
				}
				page := map[string]any{"items": []any{map[string]string{"name": "same-name", "generation": fmt.Sprint(9007199254740992 + calls), "size": "1"}}}
				if mode == "empty-page" && calls == 1 {
					page["items"] = []any{}
				}
				if calls == 1 || ((mode == "200-pages" || mode == "201-pages") && calls < 200) || mode == "201-pages" {
					page["nextPageToken"] = fmt.Sprint(calls)
				}
				if mode == "cycle" {
					page["nextPageToken"] = "1"
				}
				raw, _ := json.Marshal(page)
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			got, err := r.teardownObjects(ctx, teardownObjectsTarget())
			switch mode {
			case "two-pages", "empty-page", "200-pages":
				var result struct {
					Objects []struct{ Name, Generation, Size string } `json:"objects"`
				}
				want := 2
				if mode == "200-pages" {
					want = 200
				}
				count := want
				if mode == "empty-page" {
					count = 1
				}
				if err != nil || !got.Exists || json.Unmarshal(got.Resource, &result) != nil || calls != want || len(result.Objects) != count {
					t.Fatal("incomplete inventory", err, calls, len(result.Objects))
				}
				if result.Objects[len(result.Objects)-1].Generation != fmt.Sprint(9007199254740992+want) {
					t.Fatal("generation lost precision")
				}
			case "later-404":
				if err != nil || got.Exists || string(got.Resource) != "null" || calls != 2 {
					t.Fatal("404 semantics changed")
				}
			default:
				want := 2
				if mode == "201-pages" {
					want = 200
				}
				if err == nil || got.Exists || len(got.Resource) != 0 || calls != want {
					t.Fatal("partial inventory escaped", err, calls)
				}
			}
		})
	}
}

func TestGoogleTeardownObjectsNoDeletionOnPartialInventory(t *testing.T) {
	for _, mode := range []string{"success", "later-failure", "bad-generation", "post-read-failure", "delete-failure"} {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			resource := review.Resources[5]
			model.objects = []map[string]any{{"name": "café/雪/😀", "generation": "9007199254740993"}, {"name": "café/雪/😀", "generation": "9007199254740994"}}
			if mode == "bad-generation" {
				model.objects[0]["generation"] = "bad"
			}
			if mode == "delete-failure" {
				model.failRemove = resource.Step + "-object-00001"
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "storage.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.URL.Path != "/storage/v1/b/"+resource.Name+"/o" {
					t.Fatal("wrong bucket")
				}
				if (mode == "later-failure" && calls == 2) || (mode == "post-read-failure" && len(model.objects) == 0) {
					return inheritedRoleHTTPResponse(req, "{}", 503), nil
				}
				page := map[string]any{"items": model.objects}
				if mode == "later-failure" && calls == 1 {
					page["nextPageToken"] = "next"
				}
				raw, _ := json.Marshal(page)
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			ops := model.ops()
			modelRead := ops.read
			ops.read = func(target teardownTarget) (teardownObservation, error) {
				if target.Kind == "objects" {
					return c.teardownReader(context.Background(), runtime)(target)
				}
				return modelRead(target)
			}
			remove := ops.remove
			ops.remove = func(step string, target teardownTarget) ([]byte, error) {
				if target.Kind == "object" && (target.Name != "café/雪/😀" || target.Bucket != resource.Name || (target.Generation != "9007199254740993" && target.Generation != "9007199254740994")) {
					t.Fatal("object identity changed")
				}
				return remove(step, target)
			}
			state, err := teardownResource(context.Background(), ops, teardownTarget{Account: review.Account, Project: review.Project}, resource, review.Resources)
			removes := strings.Count(strings.Join(model.log, "\n"), "remove:")
			switch mode {
			case "success":
				if err != nil || state != "deleted" || removes != 3 || calls != 2 {
					t.Fatal(state, err, removes, calls)
				}
			case "later-failure", "bad-generation":
				if err == nil || removes != 0 || len(model.records) != 0 {
					t.Fatal("partial list caused mutation", err, removes)
				}
			case "post-read-failure":
				if err == nil || removes != 2 || calls != 2 {
					t.Fatal("postread failure repeated deletion", err, removes, calls)
				}
			case "delete-failure":
				if err == nil || removes != 1 || calls != 1 {
					t.Fatal("ambiguous deletion repeated", err, removes, calls)
				}
			}
			if len(commandLog(t, sdk)) != before {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleTeardownObjectsAggregateBound(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := 0
	item := map[string]string{"name": strings.Repeat("a", 1024), "generation": "1", "size": "1"}
	items := make([]map[string]string, 1000)
	for i := range items {
		items[i] = item
	}
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storage.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if calls > 10 {
			t.Fatal("aggregate response unbounded")
		}
		raw, _ := json.Marshal(map[string]any{"items": items, "nextPageToken": fmt.Sprint(calls)})
		return inheritedRoleHTTPResponse(req, string(raw), 200), nil
	})
	got, err := r.teardownObjects(context.Background(), teardownObjectsTarget())
	if err == nil || got.Exists || len(got.Resource) != 0 || calls < 2 || calls > 10 {
		t.Fatal("partial oversized inventory escaped", err, calls)
	}
}
