// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleInstancePowerPolling(t *testing.T) {
	for _, action := range []string{"stop", "start"} {
		submission, _, done, received := pendingInstancePowerFixture(t, action)
		target, dispatched := submission.target, submission.dispatchedAt
		for _, fault := range []string{"none", "first denied", "denied", "absent", "quota", "unavailable", "id", "target", "request", "zone", "action", "insert time", "start time", "start removed", "status regressed", "progress regressed", "unknown", "duplicate", "null", "malformed", "provider error", "oversized", "canceled", "expired", "backward", "initial canceled", "initial expired", "project"} {
			t.Run(action+"/"+fault, func(t *testing.T) {
				var fields map[string]any
				if json.Unmarshal(done, &fields) != nil {
					t.Fatal("fixture")
				}
				fields["status"], fields["progress"] = "RUNNING", 50
				delete(fields, "endTime")
				initial, _ := json.Marshal(fields)

				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
				c, _, sdk := googleSnapshotClientFixture(t, r)
				c.reuseIdentities()
				at := received
				c.clock = func() time.Time { return at }
				until, project := at.Add(time.Minute), "123456789"
				if fault == "project" {
					project = "987654321"
				}
				if fault == "initial expired" {
					until = at
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "initial canceled" {
					cancel()
				}
				calls, base := 0, r.base
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					calls++
					if calls > 2 || req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/operations/operation-example" || req.URL.Query().Get("fields") != instanceOperationProjection || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" {
						t.Fatal("unscoped/retried polling read")
					}
					body, status := string(initial), 200
					if calls == 1 && fault == "first denied" {
						status = 403
					}
					if calls == 2 {
						body = string(done)
						switch fault {
						case "denied":
							status = 403
						case "absent":
							status = 404
						case "quota":
							status = 429
						case "unavailable":
							status = 503
						case "id":
							body = strings.Replace(body, `"id":"3001"`, `"id":"3999"`, 1)
						case "target":
							body = strings.Replace(body, `"targetId":"4001"`, `"targetId":"2999"`, 1)
						case "request":
							body = strings.Replace(body, target.RequestID, "22222222-2222-4333-8444-555555555555", 1)
						case "zone":
							body = strings.ReplaceAll(body, "us-central1-a", "us-central1-b")
						case "insert time":
							body = strings.Replace(body, dispatched.Add(time.Second).Format(time.RFC3339Nano), dispatched.Add(1500*time.Millisecond).Format(time.RFC3339Nano), 1)
						case "start time":
							body = strings.Replace(body, dispatched.Add(2*time.Second).Format(time.RFC3339Nano), dispatched.Add(2500*time.Millisecond).Format(time.RFC3339Nano), 1)
						case "action":
							body = strings.Replace(body, `"operationType":"`+action+`"`, `"operationType":"delete"`, 1)
						case "start removed":
							delete(fields, "startTime")
							raw, _ := json.Marshal(fields)
							body = string(raw)
						case "status regressed":
							fields["status"] = "PENDING"
							raw, _ := json.Marshal(fields)
							body = string(raw)
						case "progress regressed":
							fields["progress"] = 49
							raw, _ := json.Marshal(fields)
							body = string(raw)
						case "unknown":
							body = `{"unknown":true,` + body[1:]
						case "duplicate":
							body = `{"id":"3001",` + body[1:]
						case "null":
							body = `{"httpErrorMessage":null,` + body[1:]
						case "malformed":
							body = `{`
						case "provider error":
							body = `{"error":{"errors":[{"message":"sensitive detail"}]},` + body[1:]
						case "oversized":
							body = strings.Repeat("x", int(readStdoutLimit)+1)
						case "canceled":
							cancel()
						case "expired":
							at = until
						case "backward":
							at = at.Add(-time.Second)
						}
					}
					if status != 200 {
						body = `{"error":{"message":"sensitive detail"}}`
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				})
				got, err := c.waitOriginalInstancePowerOperation(ctx, submission, project, until, time.Millisecond)
				if fault == "none" {
					var b bytes.Buffer
					if json.Indent(&b, done, "", "  ") != nil {
						t.Fatal("fixture")
					}
					b.WriteByte('\n')
					expected := b.Bytes()
					if err != nil || !bytes.Equal(got, expected) {
						t.Fatal("original completed operation bytes", err)
					}
				} else if err == nil || len(got) != 0 || strings.Contains(err.Error(), "sensitive") {
					t.Fatal("unsafe polling result", err)
				}
				want := 2
				if fault == "first denied" {
					want = 1
				}
				if fault == "initial canceled" || fault == "initial expired" || fault == "project" {
					want = 0
				}
				if calls != want {
					t.Fatal("poll reused, retried or bypassed precondition", calls, want)
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				if strings.Contains(log, "compute ") {
					t.Fatal("legacy fallback or mutation")
				}
				if strings.Contains(log, " create ") || strings.Contains(log, " delete ") {
					t.Fatal("poll mutation")
				}
			})
		}
	}
}

// Model the installed SDK JSON printer for the legacy comparison, including
// whitespace. Submission custody remains bound to exactly these fixture bytes.
func googlePowerOperationFixture(t *testing.T, sdk string, submission *instancePowerSubmission) {
	t.Helper()
	var b bytes.Buffer
	if err := json.Indent(&b, submission.response, "", "  "); err != nil {
		t.Fatal(err)
	}
	b.WriteByte('\n')
	submission.response = bytes.Clone(b.Bytes())
	scriptResponse(t, sdk, "compute_operations_describe_operation-example", string(submission.response), 0)
}
