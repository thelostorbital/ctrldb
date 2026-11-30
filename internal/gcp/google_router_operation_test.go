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

func routerOperationFixture(t *testing.T, status string) (sdkRouterInsertTarget, []byte, time.Time, time.Time) {
	t.Helper()
	target := routerTargetFixture(t)
	received := fixedClock()
	dispatched := received.Add(-3 * time.Second)
	fields := map[string]any{
		"region": "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1",
		"kind":   "compute#operation", "id": "3001", "name": "operation-example",
		"selfLink": "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/operations/operation-example",
		"targetId": "2001", "targetLink": "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/routers/ctrldb-example-router",
		"operationType": "insert", "status": status, "user": target.Account, "clientOperationId": target.RequestID,
		"insertTime": dispatched.Add(time.Second), "progress": 0,
	}
	if status == "DONE" {
		fields["endTime"] = received.Add(-time.Second)
		fields["progress"] = 100
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return target, raw, dispatched, received
}

func TestGoogleOriginalRouterOperationPolling(t *testing.T) {
	for _, fault := range []string{"none", "region", "operation id", "operation name", "target id", "insert time", "unknown", "duplicate", "malformed", "provider error", "first denied", "denied", "absent", "quota", "unavailable", "oversized", "cancel", "expiry", "tampered name"} {
		t.Run(fault, func(t *testing.T) {
			target, initial, dispatched, received := routerOperationFixture(t, "RUNNING")
			_, done, _, _ := routerOperationFixture(t, "DONE")
			submission, err := parseRouterSubmission(initial, target, dispatched, received)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "tampered name" {
				submission.operationName = "operation-foreign"
			}
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			r, identities := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
			base, calls := r.base, 0
			at := received.Add(time.Second)
			until := at.Add(30 * time.Second)
			c.clock = func() time.Time { return at }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/operations/operation-example" || req.URL.Query().Get("fields") != googleRegionalOperationFields || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("wrong original operation request")
				}
				raw, status := string(initial), 200
				if calls == 1 && fault == "first denied" {
					status = 403
				}
				if calls == 2 {
					raw = string(done)
					switch fault {
					case "region":
						raw = strings.ReplaceAll(raw, "us-central1", "us-east1")
					case "operation id":
						raw = strings.Replace(raw, `"id":"3001"`, `"id":"3002"`, 1)
					case "operation name":
						raw = strings.ReplaceAll(raw, "operation-example", "operation-foreign")
					case "target id":
						raw = strings.Replace(raw, `"targetId":"2001"`, `"targetId":"2002"`, 1)
					case "insert time":
						var w map[string]any
						_ = json.Unmarshal(done, &w)
						w["insertTime"] = dispatched.Add(1500 * time.Millisecond)
						b, _ := json.Marshal(w)
						raw = string(b)
					case "unknown":
						raw = `{"unknown":true,` + raw[1:]
					case "duplicate":
						raw = `{"id":"3001",` + raw[1:]
					case "malformed":
						raw = `{`
					case "provider error":
						raw = `{"error":{"errors":[{"message":"SYNTHETIC_SECRET_VALUE"}]},` + raw[1:]
					case "denied":
						status = 403
					case "absent":
						status = 404
					case "quota":
						status = 429
					case "unavailable":
						status = 503
					case "oversized":
						raw = strings.Repeat("x", int(readStdoutLimit)+1)
					case "cancel":
						cancel()
					case "expiry":
						at = until
					}
				}
				if status != 200 {
					raw = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`
				}
				if fault == "none" && calls == 2 {
					raw = strings.Replace(raw, `"status":"DONE",`, "", 1)
					raw = `{"status":"DONE",` + raw[1:]
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			raw, err := c.waitOriginalRouterOperation(ctx, submission, "123456789", until, time.Millisecond)
			if fault == "none" {
				var expected bytes.Buffer
				if json.Indent(&expected, done, "", "  ") != nil {
					t.Fatal("fixture encoding")
				}
				expected.WriteByte('\n')
				if err != nil || !bytes.Equal(raw, expected.Bytes()) {
					t.Fatal("legacy completed-operation bytes changed", err)
				}
			} else if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("unsafe completed operation", err)
			}
			want := 2
			if fault == "first denied" {
				want = 1
			}
			if fault == "tampered name" {
				want = 0
			}
			if calls != want {
				t.Fatal("reused, retried or rediscovered operation", calls)
			}
			if want == 0 && (*identities != [3]int{} || len(commandLog(t, sdk)) != 0) {
				t.Fatal("tampered operation reached provider")
			}
			if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "compute operations") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleOriginalRouterOperationLegacyFreshness(t *testing.T) {
	target, initial, dispatched, received := routerOperationFixture(t, "RUNNING")
	_, done, _, _ := routerOperationFixture(t, "DONE")
	submission, err := parseRouterSubmission(initial, target, dispatched, received)
	if err != nil {
		t.Fatal(err)
	}
	c, sdk, _ := bootImageTestClient(t)
	c.clock = func() time.Time { return received.Add(time.Second) }
	c.reuseIdentities()
	scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", string(initial), string(done))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := c.waitOriginalRouterOperation(ctx, submission, "123456789", received.Add(30*time.Second), time.Millisecond)
	if err != nil || !bytes.Equal(got, done) || strings.Count(strings.Join(commandLog(t, sdk), "\n"), "compute operations describe operation-example") != 2 {
		t.Fatal("operation polling reused running state", err, bytes.Equal(got, done), string(got), string(done), commandLog(t, sdk))
	}
}
