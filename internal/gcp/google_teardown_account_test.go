// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

const teardownAccountFixture = `{"uniqueId":"104000000000000000001","email":"fixture@example-project.iam.gserviceaccount.com","disabled":false,"etag":"+/8=","futureField":"fictional"}`

func teardownAccountTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "service-account", Name: "104000000000000000001"}
}

// teardownAccountList is the project account list the IAM fixture serves; it
// proves a 403-answered account absent only when the account is missing.
func teardownAccountList(req *http.Request, email string, listed bool) *http.Response {
	accounts := `[]`
	if listed {
		accounts = `[{"email":"` + email + `","projectId":"example-project","uniqueId":"104000000000000000001"}]`
	}
	return inheritedRoleHTTPResponse(req, `{"accounts":`+accounts+`}`, 200)
}

func teardownAccountReaderFixture(t *testing.T, raw string, status int, listed bool) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "iam.googleapis.com" {
			return base.RoundTrip(req)
		}
		if req.Method == "GET" && req.URL.EscapedPath() == "/v1/projects/example-project/serviceAccounts" {
			return teardownAccountList(req, "fixture@example-project.iam.gserviceaccount.com", listed), nil
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/v1/projects/-/serviceAccounts/104000000000000000001" || req.URL.RawQuery != "alt=json&prettyPrint=false" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownAccountFullFreshObservation(t *testing.T) {
	r, calls := teardownAccountReaderFixture(t, teardownAccountFixture, 200, true)
	c, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background())(teardownAccountTarget())
		var resource map[string]any
		if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &resource) != nil || resource["uniqueId"] != "104000000000000000001" || resource["futureField"] != "fictional" {
			t.Fatal("full response changed", err)
		}
		got.Resource[0] = 0
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("cached or SDK read")
	}
}

// Absence is a 404, or a 403 (IAM's answer for a deleted account, live
// attempt 103) whose account is missing from the project list. A 403 for a
// still-listed account is the named listed refusal; every other status stops.
func TestGoogleTeardownAccountAbsentOnly404OrUnlisted403(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		for _, listed := range []bool{true, false} {
			r, calls := teardownAccountReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status, listed)
			got, err := r.teardownAccount(context.Background(), teardownAccountTarget())
			if status == 404 || status == 403 && !listed {
				if err != nil || got.Exists || string(got.Resource) != "null" {
					t.Fatal("absence lost", status, listed, err)
				}
			} else if status == 403 && !errors.Is(err, errTeardownAccountListed) {
				t.Fatal("listed refusal not named", err)
			} else if err == nil || got.Exists || len(got.Resource) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("failure accepted", status, listed, err)
			}
			if *calls != 1 {
				t.Fatal("retried", status, *calls)
			}
		}
	}
}

func TestGoogleTeardownAccountInterruption(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "body", "foreign-account", "selector"} {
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
				res := inheritedRoleHTTPResponse(req, teardownAccountFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownAccountTarget()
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
				target.Name = "fixture@example-project.iam.gserviceaccount.com"
			}
			got, err := c.teardownReader(ctx)(target)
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
func TestGoogleTeardownAccountIdentityStopsDeletion(t *testing.T) {
	for _, mode := range []string{"present", "absent", "foreign", "changed-id", "partial", "denied", "post-read-403-unlisted", "post-read-403-listed", "post-read-403-lagging"} {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			resource := review.Resources[7]
			resource.Kind = "service-account"
			resource.Location = ""
			model.resources[tdKey("service-account", resource.ID)] = map[string]any{"uniqueId": resource.ID, "email": resource.Name}
			ops := model.ops()
			oldRead := ops.read
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls, lagging := 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "iam.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method == "GET" && req.URL.Path == "/v1/projects/example-project/serviceAccounts" {
					_, exists := model.resources[tdKey("service-account", "104000000000000000001")]
					// The live list kept a deleted account for seconds.
					if !exists && mode == "post-read-403-lagging" && lagging < 2 {
						lagging++
						exists = true
					}
					return teardownAccountList(req, resource.Name, exists || mode == "post-read-403-listed"), nil
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/v1/projects/-/serviceAccounts/104000000000000000001" || req.URL.RawQuery != "alt=json&prettyPrint=false" {
					t.Fatal("unsafe teardown read")
				}
				if mode == "denied" || (strings.HasPrefix(mode, "post-read-403") && calls > 1) {
					return inheritedRoleHTTPResponse(req, "{}", 403), nil
				}
				row, exists := model.resources[tdKey("service-account", "104000000000000000001")]
				if mode == "absent" || !exists {
					return inheritedRoleHTTPResponse(req, "{}", 404), nil
				}
				raw, _ := json.Marshal(row)
				if mode == "changed-id" {
					raw = bytes.ReplaceAll(raw, []byte("104000000000000000001"), []byte("104000000000000000002"))
				}
				if mode == "partial" {
					raw = []byte(`{"email":"host@example-project.iam.gserviceaccount.com"}`)
				}
				if mode == "foreign" {
					raw = bytes.ReplaceAll(raw, []byte("host@example-project"), []byte("foreign@example-project"))
				}
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			c, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			ops.read = func(target teardownTarget) (teardownObservation, error) {
				if target.Kind == "service-account" {
					return c.teardownReader(context.Background())(target)
				}
				return oldRead(target)
			}
			state, err := teardownResource(context.Background(), ops, teardownTarget{Account: review.Account, Project: review.Project}, resource, review.Resources[7:])
			removes := strings.Count(strings.Join(model.log, "\n"), "remove:")
			switch mode {
			case "present", "post-read-403-unlisted":
				if err != nil || state != "deleted" || removes != 1 || calls != 3 {
					t.Fatal("delete observation changed", state, err, calls, removes)
				}
			case "post-read-403-lagging":
				if err != nil || state != "deleted" || removes != 1 || calls != 5 || lagging != 2 {
					t.Fatal("list lag after deletion not waited out", state, err, calls, removes)
				}
			case "post-read-403-listed":
				if err == nil || !strings.Contains(err.Error(), "still present at deadline") || removes != 1 || calls < 3 {
					t.Fatal("still-listed account accepted as deleted or retried", err, removes, calls)
				}
			case "absent":
				if err != nil || state != "absent" || removes != 0 || calls != 2 {
					t.Fatal("absence changed", state, err, calls)
				}
			case "denied":
				// A refused read of a listed account is re-read for
				// teardownAccountSettleT (live attempt 162), never taken as
				// absent and never deleted.
				if err == nil || removes != 0 || len(model.records) != 0 || calls < 2 || calls > int(teardownAccountSettleT/teardownPoll)+1 {
					t.Fatal("listed refused account admitted or not re-read", state, err, calls)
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

func TestGoogleTeardownAccountHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "project-path", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownAccountHTTP{target: teardownAccountTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownAccountFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://iam.googleapis.com/v1/projects/-/serviceAccounts/104000000000000000001?alt=json&prettyPrint=false", nil)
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
				req.URL.Path = "/v1/projects/-/serviceAccounts/fixture@example-project.iam.gserviceaccount.com"
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "project-path":
				req.URL.Path = "/v1/projects/example-project/serviceAccounts/104000000000000000001"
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

func TestGoogleTeardownAccountResponseCompatibility(t *testing.T) {
	for _, pair := range [][2]string{
		{`{"uniqueId":"104000000000000000001","disabled":false,"etag":"+/8=","future":{"id":9007199254740993}}`, `{"disabled":false,"etag":"-_8=","future":{"id":9007199254740993},"uniqueId":"104000000000000000001"}`},
		{`{"uniqueId":null,"disabled":null,"etag":null,"email":""}`, `{"email":""}`},
	} {
		r, calls := teardownAccountReaderFixture(t, pair[0], 200, true)
		got, err := r.teardownAccount(context.Background(), teardownAccountTarget())
		if err != nil || !got.Exists || *calls != 1 || string(got.Resource) != pair[1] {
			t.Fatal("response changed", err, string(got.Resource))
		}
	}
	for _, raw := range []string{`null`, `[]`, `{"uniqueId":1}`, `{"disabled":0}`, `{"email":{}}`, `{"etag":"invalid!"}`, `{"uniqueId":"1","uniqueId":"2"}`, teardownAccountFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownAccountReaderFixture(t, raw, 200, true)
		got, err := r.teardownAccount(context.Background(), teardownAccountTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed accepted", err)
		}
	}
}
