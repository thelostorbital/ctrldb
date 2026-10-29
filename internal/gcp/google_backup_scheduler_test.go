// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func backupSchedulerNativeFixture(t *testing.T) (BackupTransferPlan, string, string, backupReplicationExpectation) {
	t.Helper()
	request := backupTransferFixture(t)
	plan, err := RenderBackupTransfer(request, "ctrldb-example")
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if json.Unmarshal(plan.SchedulerJSON(), &wire) != nil {
		t.Fatal("fixture")
	}
	expected := backupReplicationExpectation{at: runTestNow.Add(-time.Minute), state: "PAUSED"}
	wire["state"], wire["userUpdateTime"] = expected.state, expected.at.Format(time.RFC3339Nano)
	return plan, request.Home.Configuration.Region(), string(backupBucketJSON(t, wire)), expected
}

func TestGoogleBackupSchedulerConnected(t *testing.T) {
	for _, fault := range []string{"none", "denied", "absent", "quota", "transient", "malformed", "null", "trailing", "duplicate", "unknown", "alias", "nested alias", "foreign name", "changed update", "changed state", "changed schedule", "alternative target", "foreign header", "oidc token", "null retry", "oversized", "canceled", "deadline", "identity drift", "number drift"} {
		t.Run(fault, func(t *testing.T) {
			plan, region, good, expected := backupSchedulerNativeFixture(t)
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, reader)
			c.clock = runTestClock
			c.reuseIdentities()
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			locationCalls, jobCalls, base := 0, 0, reader.base
			second := false
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if second && req.URL.Host == "www.googleapis.com" && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, `{"email":"foreign@example.com","verified_email":true}`, 200), nil
				}
				if second && req.URL.Host == "cloudresourcemanager.googleapis.com" && fault == "number drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "cloudscheduler.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != "GET" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("read capability or credentials changed")
				}
				if req.URL.Path == "/v1/projects/example-project/locations" {
					locationCalls++
					return inheritedRoleHTTPResponse(req, `{"locations":[{"locationId":"`+region+`"}]}`, 200), nil
				}
				jobCalls++
				q := req.URL.Query()
				if req.URL.Path != "/v1/projects/example-project/locations/"+region+"/jobs/ctrldb-example" || q.Get("fields") != "name,description,schedule,timeZone,userUpdateTime,state,retryConfig,attemptDeadline,httpTarget,pubsubTarget,appEngineHttpTarget" || q.Get("alt") != "json" || len(q) != 2 || jobCalls > 2 {
					t.Fatal("scope, full projection, enum representation or retries changed")
				}
				raw, status := good, 200
				if second {
					switch fault {
					case "denied":
						status = 403
					case "absent":
						status = 404
					case "quota":
						status = 429
					case "transient":
						status = 503
					case "malformed":
						raw = `{`
					case "null":
						raw = `null`
					case "trailing":
						raw += ` {}`
					case "duplicate":
						raw = strings.TrimSuffix(raw, "}") + `,"state":"PAUSED"}`
					case "unknown":
						raw = strings.TrimSuffix(raw, "}") + `,"unexpected":true}`
					case "alias":
						raw = strings.Replace(raw, `"state":`, `"STATE":`, 1)
					case "nested alias":
						raw = strings.Replace(raw, `"serviceAccountEmail":`, `"SERVICEACCOUNTEMAIL":`, 1)
					case "foreign name":
						raw = strings.ReplaceAll(raw, "/jobs/ctrldb-example", "/jobs/foreign-job")
					case "changed update":
						raw = strings.ReplaceAll(raw, expected.at.Format(time.RFC3339Nano), expected.at.Add(time.Second).Format(time.RFC3339Nano))
					case "changed state":
						raw = strings.Replace(raw, `"PAUSED"`, `"ENABLED"`, 1)
					case "changed schedule":
						var object map[string]any
						_ = json.Unmarshal([]byte(raw), &object)
						object["schedule"] = "* * * * *"
						raw = string(backupBucketJSON(t, object))
					case "alternative target":
						raw = strings.TrimSuffix(raw, "}") + `,"pubsubTarget":{"topicName":"projects/example-project/topics/foreign"}}`
					case "foreign header":
						raw = strings.Replace(raw, `"headers":{`, `"headers":{"X-Foreign":"hidden",`, 1)
					case "oidc token":
						raw = strings.Replace(raw, `"oauthToken":`, `"oidcToken":`, 1)
					case "null retry":
						var object map[string]any
						_ = json.Unmarshal([]byte(raw), &object)
						object["retryConfig"] = nil
						raw = string(backupBucketJSON(t, object))
					case "oversized":
						raw = strings.Repeat(" ", int(readStdoutLimit)+1)
					case "canceled":
						cancel()
					case "deadline":
						<-req.Context().Done()
						return nil, req.Context().Err()
					}
					if status != 200 {
						raw = `{"error":{"message":"sensitive detail"}}`
					}
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			want, err := plan.CompareScheduler([]byte(good), expected.at, runTestNow, expected.state)
			if err != nil {
				t.Fatal(err)
			}
			first, err := c.readBackupScheduler(ctx, common, region, "ctrldb-example", plan, expected)
			if err != nil || first != want {
				t.Fatal("initial canonical observation", err)
			}
			second = true
			if fault == "deadline" {
				c.commandTimeout = 100 * time.Millisecond
			}
			got, err := c.readBackupScheduler(withFreshReads(ctx), common, region, "ctrldb-example", plan, expected)
			if (err == nil) != (fault == "none") || (err == nil && got != want) || (err != nil && (got != (BackupSchedulerObservation{}) || strings.Contains(err.Error(), "sensitive"))) {
				t.Fatal("late evidence accepted or canonical observation changed", err)
			}
			wantCalls := 2
			if fault == "identity drift" || fault == "number drift" {
				wantCalls = 1
			}
			if jobCalls != wantCalls || locationCalls != wantCalls {
				t.Fatal("freshness, retry or identity-before-dispatch", jobCalls, locationCalls)
			}
			if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "scheduler ") {
				t.Fatal("native path used legacy transport")
			}
		})
	}
}

func TestGoogleBackupSchedulerAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "canceled", "zero timeout", "large timeout", "account", "project", "number", "region", "name"} {
		t.Run(fault, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			reader.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid input dispatched"); return nil, nil })
			c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			region, name := "us-central1", "ctrldb-example"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "nil client":
				c = nil
			case "nil context":
				ctx = nil
			case "canceled":
				cancel()
			case "zero timeout":
				c.commandTimeout = 0
			case "large timeout":
				c.commandTimeout = readTimeout + time.Second
			case "account":
				common.account = "invalid"
			case "project":
				common.project = "../foreign"
			case "number":
				common.projectNumber = "foreign"
			case "region":
				region = "../foreign"
			case "name":
				name = "../foreign"
			}
			if raw, err := c.googleBackupScheduler(ctx, common, region, name); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission accepted")
			}
		})
	}
}

func TestGoogleBackupSchedulerRequestBoundary(t *testing.T) {
	target := googleBackupSchedulerTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "us-central1", "ctrldb-example"}
	for _, fault := range []string{"host", "path", "scheme", "method", "body", "query", "duplicate", "fields", "conditional", "fragment", "user", "host override", "invalid query"} {
		t.Run(fault, func(t *testing.T) {
			tr := &googleBackupSchedulerHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe request dispatched"); return nil, nil })}
			req, _ := http.NewRequest("GET", "https://cloudscheduler.googleapis.com/v1/"+target.resource()+"?%24alt=json%3Benum-encoding%3Dint", nil)
			switch fault {
			case "host":
				req.URL.Host = "other.invalid"
			case "path":
				req.URL.Path += "/other"
			case "scheme":
				req.URL.Scheme = "http"
			case "method":
				req.Method = "POST"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "query":
				req.URL.RawQuery = ""
			case "duplicate":
				req.URL.RawQuery += "&%24alt=json%3Benum-encoding%3Dint"
			case "fields":
				req.URL.RawQuery += "&fields=name"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "fragment":
				req.URL.Fragment = "foreign"
			case "user":
				req.URL.User = url.User("foreign")
			case "host override":
				req.Host = "other.invalid"
			case "invalid query":
				req.URL.RawQuery += "&x=%zz"
			}
			if _, err := tr.RoundTrip(req); err == nil {
				t.Fatal("unsafe request accepted")
			}
		})
	}
}

func TestGoogleBackupSchedulerHTTPS(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			_, region, good, _ := backupSchedulerNativeFixture(t)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Method != "GET" || req.Host != "cloudscheduler.googleapis.com" || req.URL.Path != "/v1/projects/example-project/locations/"+region+"/jobs/ctrldb-example" || req.URL.Query().Get("fields") != googleBackupSchedulerFields || req.URL.Query().Get("alt") != "json" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("HTTPS scope changed")
					w.WriteHeader(400)
					return
				}
				if mode == "redirect" {
					w.Header().Set("Location", "https://foreign.invalid/sensitive")
					w.WriteHeader(302)
					return
				}
				if mode == "deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, good)
			}))
			defer server.Close()
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudscheduler.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			target := googleBackupSchedulerTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, region, "ctrldb-example"}
			raw, err := r.backupScheduler(ctx, target)
			if calls.Load() != 1 || (err == nil) != (mode == "success") || (err == nil && string(raw) != good) || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
				t.Fatal("HTTPS response/redirect/cancellation changed", err, calls.Load())
			}
		})
	}
}

func TestGoogleBackupSchedulerReuseAndFreshness(t *testing.T) {
	_, region, good, _ := backupSchedulerNativeFixture(t)
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls, fail := r.base, 0, false
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "cloudscheduler.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if fail {
			return inheritedRoleHTTPResponse(req, `{}`, 503), nil
		}
		return inheritedRoleHTTPResponse(req, good, 200), nil
	})
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int, wantError bool) []byte {
		t.Helper()
		raw, err := c.googleBackupScheduler(ctx, common, region, "ctrldb-example")
		if calls != want || (err != nil) != wantError || (err != nil && len(raw) != 0) || (err == nil && string(raw) != good) {
			t.Fatal("reuse boundary", err, calls, want)
		}
		return raw
	}
	ctx := context.Background()
	raw := check(ctx, 1, false)
	raw[0] = 'x'
	check(ctx, 1, false)
	noteProviderMutation("lock")
	check(ctx, 1, false)
	noteProviderMutation("storage")
	check(ctx, 2, false)
	check(withFreshReads(ctx), 3, false)
	now = now.Add(readDedupWindow)
	check(ctx, 4, false)
	fail = true
	check(withFreshReads(ctx), 5, true)
	check(ctx, 6, true)
	fail = false
	check(ctx, 7, false)
	common.projectNumber = "987654321"
	check(ctx, 7, true)
}
