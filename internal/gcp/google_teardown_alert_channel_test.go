// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const teardownAlertChannelFixture = `{"name":"projects/example-project/notificationChannels/12345","enabled":false,"verificationStatus":"VERIFIED","labels":{"email_address":"fictional@example.com"},"mutationRecords":[{"mutatedBy":"fictional@example.com","mutateTime":"2026-01-01T00:00:00Z"}],"futureField":"fictional"}`

func teardownAlertChannelTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "alert-channel", Name: "projects/example-project/notificationChannels/12345"}
}

func teardownAlertChannelReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "monitoring.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/v3/projects/example-project/notificationChannels/12345" || req.URL.RawQuery != "alt=json&prettyPrint=false" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownAlertChannelFullFreshObservation(t *testing.T) {
	r, calls := teardownAlertChannelReaderFixture(t, teardownAlertChannelFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownAlertChannelTarget())
		var resource map[string]any
		if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &resource) != nil || resource["name"] != "projects/example-project/notificationChannels/12345" || resource["futureField"] != "fictional" {
			t.Fatal("full response changed", err)
		}
		got.Resource[0] = 0
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("cached or SDK read")
	}
}

func TestGoogleTeardownAlertChannelOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownAlertChannelReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownAlertChannel(context.Background(), teardownAlertChannelTarget())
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

func TestGoogleTeardownAlertChannelInterruption(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "body", "foreign-account", "runtime", "selector"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			closed := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "monitoring.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if mode == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				res := inheritedRoleHTTPResponse(req, teardownAlertChannelFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownAlertChannelTarget()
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
				target.Name = "projects/example-project/notificationChannels/../foreign"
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
func TestGoogleTeardownAlertChannelHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "wrong-collection", "foreign-project", "projection", "duplicate-query", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownAlertChannelHTTP{target: teardownAlertChannelTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownAlertChannelFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://monitoring.googleapis.com/v3/projects/example-project/notificationChannels/12345?alt=json&prettyPrint=false", nil)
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
				req.URL.Path = "/v3/projects/example-project/notificationChannels/otherPolicy"
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "wrong-collection":
				req.URL.Path = "/v3/projects/example-project/alertPolicies/12345"
			case "foreign-project":
				req.URL.Path = "/v3/projects/foreign-project/notificationChannels/12345"
			case "projection":
				req.URL.RawQuery += "&fields=name"
			case "duplicate-query":
				req.URL.RawQuery += "&alt=json"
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

func TestGoogleTeardownAlertChannelSDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/teardown_alert_channel_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Input        json.RawMessage
		Output       json.RawMessage
		Rejected     string
		StrictReject bool
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 378 {
		t.Fatal("missing SDK fixture")
	}
	for i, tc := range cases {
		r, calls := teardownAlertChannelReaderFixture(t, string(tc.Input), 200)
		got, err := r.teardownAlertChannel(context.Background(), teardownAlertChannelTarget())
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

func TestGoogleTeardownAlertChannelMalformedResponse(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"name":"a","name":"b"}`, `{"Name":"projects/example-project/notificationChannels/fixture"}`, `{"creationRecord":{"MutatedBy":"fictional"}}`, `{"description":"\ud800"}`, teardownAlertChannelFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownAlertChannelReaderFixture(t, raw, 200)
		got, err := r.teardownAlertChannel(context.Background(), teardownAlertChannelTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed response accepted", err)
		}
	}
}

func TestGoogleTeardownAlertChannelIdentity(t *testing.T) {
	for _, mode := range []string{"present", "absent", "foreign", "missing-name", "denied", "post-read-failure", "delete-failure"} {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			resource := provision.TeardownResource{Kind: "alert-channel", Step: "monitoring-channel-fixture", Name: "projects/example-project/notificationChannels/12345", ID: "12345"}
			row := map[string]any{"name": resource.Name, "enabled": false}
			model.resources[tdKey("alert-channel", resource.Name)] = row
			switch mode {
			case "foreign":
				row["name"] = "projects/example-project/notificationChannels/54321"
			case "missing-name":
				delete(row, "name")
			case "delete-failure":
				model.failRemove = resource.Step
			}
			ops := model.ops()
			remove := ops.remove
			ops.remove = func(step string, target teardownTarget) ([]byte, error) {
				if target.Kind != "alert-channel" || target.Name != resource.Name || target.Project != review.Project {
					t.Fatal("mutation identity changed")
				}
				return remove(step, target)
			}
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := reader.base
			calls := 0
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "monitoring.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/v3/"+resource.Name || req.URL.RawQuery != "alt=json&prettyPrint=false" {
					t.Fatal("unbound policy read")
				}
				if mode == "denied" || (mode == "post-read-failure" && calls > 1) {
					return inheritedRoleHTTPResponse(req, "{}", 403), nil
				}
				row, present := model.resources[tdKey("alert-channel", resource.Name)]
				if mode == "absent" || !present {
					return inheritedRoleHTTPResponse(req, "{}", 404), nil
				}
				raw, _ := json.Marshal(row)
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, reader)
			before := len(commandLog(t, sdk))
			ops.read = c.teardownReader(context.Background(), runtime)
			state, err := teardownResource(context.Background(), ops, teardownTarget{Account: review.Account, Project: review.Project}, resource, []provision.TeardownResource{resource})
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

func TestGoogleTeardownAlertChannelProjectBinding(t *testing.T) {
	for _, project := range []string{"example-project", "123456789", "999999999999", "foreign-project"} {
		t.Run(project, func(t *testing.T) {
			target := teardownAlertChannelTarget()
			target.Name = "projects/" + project + "/notificationChannels/12345"
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := reader.base
			calls := 0
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "monitoring.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.URL.Path != "/v3/"+target.Name {
					t.Fatal("recorded alias changed")
				}
				raw, _ := json.Marshal(map[string]string{"name": target.Name})
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			got, err := reader.teardownAlertChannel(context.Background(), target)
			if project == "example-project" || project == "123456789" {
				if err != nil || !got.Exists || calls != 1 {
					t.Fatal("verified project alias rejected", err, calls)
				}
			} else if err == nil || got.Exists || calls != 0 {
				t.Fatal("foreign project dispatched", err, calls)
			}
		})
	}
}

func TestGoogleTeardownAlertChannelNameBoundary(t *testing.T) {
	for _, id := range []string{"1", "9007199254740993", "fixture-Policy_1", "a._~b"} {
		target := teardownAlertChannelTarget()
		target.Name = "projects/example-project/notificationChannels/" + id
		if !validGoogleTeardownAlertChannelTarget(target) {
			t.Fatal("valid recorded name rejected")
		}
	}
	for _, name := range []string{"projects/example-project/notificationChannels/", "projects/example-project/notificationChannels/..", "projects/example-project/notificationChannels/a/b", "projects/example-project/notificationChannels/a?x=y", "projects/example-project/notificationChannels/a%2fb", "projects/example-project/alertPolicies/1", "projects/example-project/notificationChannels/" + strings.Repeat("a", 1024)} {
		target := teardownAlertChannelTarget()
		target.Name = name
		reader, calls := teardownAlertChannelReaderFixture(t, teardownAlertChannelFixture, 200)
		got, err := reader.teardownAlertChannel(context.Background(), target)
		if err == nil || got.Exists || *calls != 0 {
			t.Fatal("invalid name dispatched")
		}
	}
}

func TestGoogleTeardownAlertChannelExpandedBound(t *testing.T) {
	raw := `{"future":"` + strings.Repeat("雪", int(readStdoutLimit)/6) + `"}`
	r, calls := teardownAlertChannelReaderFixture(t, raw, 200)
	got, err := r.teardownAlertChannel(context.Background(), teardownAlertChannelTarget())
	if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
		t.Fatal("expanded policy exceeded legacy bound")
	}
}
