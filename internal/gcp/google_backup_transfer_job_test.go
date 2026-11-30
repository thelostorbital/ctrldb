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

func backupTransferJobNativeFixture(t *testing.T) (BackupTransferPlan, string, time.Time) {
	t.Helper()
	plan, err := RenderBackupTransfer(backupTransferFixture(t), "ctrldb-example")
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if json.Unmarshal(plan.JobJSON(), &wire) != nil {
		t.Fatal("fixture")
	}
	created := runTestNow.Add(-time.Minute)
	wire["creationTime"], wire["lastModificationTime"] = created.Format(time.RFC3339Nano), created.Add(time.Second).Format(time.RFC3339Nano)
	return plan, string(backupBucketJSON(t, wire)), created
}

func TestGoogleBackupTransferJobConnected(t *testing.T) {
	for _, fault := range []string{"none", "enabled", "omitted false", "equivalent timestamp", "denied", "absent", "quota", "transient", "malformed", "null", "trailing", "duplicate", "unknown", "alias", "nested alias", "foreign name", "foreign project", "replacement", "future modified", "backwards modified", "missing modified", "changed status", "source delete", "destination", "identity", "native schedule", "deleted", "bad operation", "latest operation", "oversized", "canceled", "deadline", "identity drift", "number drift"} {
		t.Run(fault, func(t *testing.T) {
			plan, good, created := backupTransferJobNativeFixture(t)
			status := "DISABLED"
			if fault == "enabled" {
				status = "ENABLED"
				good = strings.ReplaceAll(good, `"DISABLED"`, `"ENABLED"`)
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			c.clock = runTestClock
			c.reuseIdentities()
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			calls, base := 0, r.base
			second := false
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if second && req.URL.Host == "www.googleapis.com" && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, `{"email":"foreign@example.com","verified_email":true}`, 200), nil
				}
				if second && req.URL.Host == "cloudresourcemanager.googleapis.com" && fault == "number drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "storagetransfer.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				q := req.URL.Query()
				if req.Method != "GET" || req.URL.Path != "/v1/transferJobs/ctrldb-example" || q.Get("projectId") != "example-project" || q.Get("alt") != "json" || len(q) != 2 || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" || calls > 2 {
					t.Fatal("full-response Get scope, credentials or retry changed")
				}
				raw, code := good, 200
				if second {
					var wire map[string]any
					_ = json.Unmarshal([]byte(good), &wire)
					spec := wire["transferSpec"].(map[string]any)
					switch fault {
					case "denied":
						code = 403
					case "absent":
						code = 404
					case "quota":
						code = 429
					case "transient":
						code = 503
					case "omitted false":
						delete(spec["transferOptions"].(map[string]any), "deleteObjectsFromSourceAfterTransfer")
					case "equivalent timestamp":
						wire["creationTime"] = created.In(time.FixedZone("offset", 3600)).Format(time.RFC3339Nano)
					case "foreign name":
						wire["name"] = "transferJobs/ctrldb-foreign"
					case "foreign project":
						wire["projectId"] = "foreign-project"
					case "replacement":
						wire["creationTime"] = created.Add(time.Second).Format(time.RFC3339Nano)
					case "future modified":
						wire["lastModificationTime"] = runTestNow.Add(time.Second).Format(time.RFC3339Nano)
					case "backwards modified":
						wire["lastModificationTime"] = created.Add(-time.Second).Format(time.RFC3339Nano)
					case "missing modified":
						delete(wire, "lastModificationTime")
					case "changed status":
						wire["status"] = "ENABLED"
					case "source delete":
						spec["transferOptions"].(map[string]any)["deleteObjectsFromSourceAfterTransfer"] = true
					case "destination":
						spec["gcsDataSink"].(map[string]any)["bucketName"] = "foreign-example-bucket"
					case "identity":
						wire["serviceAccount"] = "foreign@example-project.iam.gserviceaccount.com"
					case "native schedule":
						wire["schedule"] = map[string]any{}
					case "deleted":
						wire["deletionTime"] = created.Format(time.RFC3339Nano)
					case "bad operation":
						wire["latestOperationName"] = "transferOperations/../foreign"
					case "latest operation":
						wire["latestOperationName"] = "transferOperations/synthetic-operation"
					case "unknown":
						wire["unexpected"] = true
					}
					raw = string(backupBucketJSON(t, wire))
					switch fault {
					case "malformed":
						raw = `{`
					case "null":
						raw = `null`
					case "trailing":
						raw += ` {}`
					case "duplicate":
						raw = strings.TrimSuffix(raw, "}") + `,"status":"DISABLED"}`
					case "alias":
						raw = strings.Replace(raw, `"status":`, `"STATUS":`, 1)
					case "nested alias":
						raw = strings.Replace(raw, `"bucketName":`, `"BUCKETNAME":`, 1)
					case "oversized":
						raw = strings.Repeat(" ", int(readStdoutLimit)+1)
					case "canceled":
						cancel()
					case "deadline":
						<-req.Context().Done()
						return nil, req.Context().Err()
					}
					if code != 200 {
						raw = `{"error":{"message":"sensitive detail"}}`
					}
				}
				return inheritedRoleHTTPResponse(req, raw, code), nil
			})
			want, err := plan.CompareJob([]byte(good), created, runTestNow, status)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := c.googleBackupTransferJob(ctx, common, "ctrldb-example")
			if err != nil {
				t.Fatal("initial read", err)
			}
			first, err := plan.CompareJob(raw, created, runTestNow, status)
			if err != nil || first != want {
				t.Fatal("initial canonical proof", err)
			}
			second = true
			if fault == "deadline" {
				c.commandTimeout = 100 * time.Millisecond
			}
			raw, err = c.googleBackupTransferJob(withFreshReads(ctx), common, "ctrldb-example")
			var got BackupTransferJobObservation
			if err == nil {
				got, err = plan.CompareJob(raw, created, runTestNow, status)
			}
			valid := fault == "none" || fault == "enabled" || fault == "omitted false" || fault == "equivalent timestamp" || fault == "latest operation"
			if (err == nil) != valid || (err != nil && (got != (BackupTransferJobObservation{}) || strings.Contains(err.Error(), "sensitive"))) {
				t.Fatal("late evidence decision", err)
			}
			if valid && fault != "latest operation" && got != want {
				t.Fatal("canonical observation changed")
			}
			if fault == "latest operation" && (got.LatestOperationName != "transferOperations/synthetic-operation" || got.SHA256 == want.SHA256) {
				t.Fatal("operation drift hidden")
			}
			wantedCalls := 2
			if fault == "identity drift" || fault == "number drift" {
				wantedCalls = 1
			}
			if calls != wantedCalls {
				t.Fatal("freshness or dispatch count", calls)
			}
			if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "transfer jobs describe") {
				t.Fatal("native fallback")
			}
		})
	}
}

func TestGoogleBackupTransferJobAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "canceled", "zero timeout", "large timeout", "account", "project", "number", "name"} {
		t.Run(fault, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			reader.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid input dispatched"); return nil, nil })
			c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			name := "ctrldb-example"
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
			case "name":
				name = "../foreign"
			}
			if raw, err := c.googleBackupTransferJob(ctx, common, name); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission accepted")
			}
		})
	}
}

func TestGoogleBackupTransferJobRequestBoundary(t *testing.T) {
	target := googleBackupTransferJobTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "ctrldb-example"}
	for _, fault := range []string{"host", "path", "scheme", "method", "body", "query", "duplicate", "fields", "conditional", "fragment", "user", "host override", "invalid query"} {
		t.Run(fault, func(t *testing.T) {
			tr := &googleBackupTransferJobHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe request dispatched"); return nil, nil })}
			req, _ := http.NewRequest("GET", "https://storagetransfer.googleapis.com/v1/"+target.resource()+"?projectId=example-project&%24alt=json%3Benum-encoding%3Dint", nil)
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

func TestGoogleBackupTransferJobHTTPS(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			_, good, _ := backupTransferJobNativeFixture(t)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Method != "GET" || req.Host != "storagetransfer.googleapis.com" || req.URL.Path != "/v1/transferJobs/ctrldb-example" || req.URL.Query().Get("projectId") != "example-project" || req.URL.Query().Has("fields") || req.URL.Query().Get("alt") != "json" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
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
				if req.URL.Host == "storagetransfer.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			target := googleBackupTransferJobTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "ctrldb-example"}
			raw, err := r.backupTransferJob(ctx, target)
			if calls.Load() != 1 || (err == nil) != (mode == "success") || (err == nil && string(raw) != good) || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
				t.Fatal("HTTPS response/redirect/cancellation changed", err, calls.Load())
			}
		})
	}
}

func TestGoogleBackupTransferJobReuseAndFreshness(t *testing.T) {
	_, good, _ := backupTransferJobNativeFixture(t)
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls, fail := r.base, 0, false
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storagetransfer.googleapis.com" {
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
		raw, err := c.googleBackupTransferJob(ctx, common, "ctrldb-example")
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

func TestGoogleBackupTransferJobLegacyParity(t *testing.T) {
	plan, good, created := backupTransferJobNativeFixture(t)
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, _, sdk := googleSnapshotClientFixture(t, r)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "storagetransfer.googleapis.com" {
			return inheritedRoleHTTPResponse(req, good, 200), nil
		}
		return base.RoundTrip(req)
	})
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	native, err := c.googleBackupTransferJob(context.Background(), common, "ctrldb-example")
	if err != nil {
		t.Fatal(err)
	}
	c.googleIdentity = nil
	scriptResponse(t, sdk, "transfer_jobs_describe_transferJobs_ctrldb-example", good, 0)
	legacy, err := c.googleBackupTransferJob(context.Background(), common, "ctrldb-example")
	if err != nil {
		t.Fatal(err)
	}
	a, ae := plan.CompareJob(native, created, runTestNow, "DISABLED")
	b, be := plan.CompareJob(legacy, created, runTestNow, "DISABLED")
	if ae != nil || be != nil || a != b {
		t.Fatal("transport changed canonical observation", ae, be)
	}
}
