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

func TestGoogleAddressOperationPolling(t *testing.T) {
	target := addressTargetFixture(t)
	dispatched := fixedClock()
	received := dispatched.Add(2 * time.Second)
	scope := "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1"
	completed := map[string]any{"kind": "compute#operation", "id": "9005", "name": "operation-example-address", "selfLink": scope + "/operations/operation-example-address", "targetId": "5001", "targetLink": scope + "/addresses/ctrldb-example-address", "operationType": "insert", "status": "DONE", "user": target.Account, "insertTime": dispatched, "clientOperationId": target.RequestID, "region": scope, "progress": 100, "startTime": dispatched.Add(500 * time.Millisecond), "endTime": dispatched.Add(time.Second)}
	done, _ := json.Marshal(completed)
	for _, fault := range []string{"none", "repeated", "legacy", "first denied", "denied", "absent", "quota", "unavailable", "id", "name", "target", "request", "scope", "action", "insert time", "start time", "unknown", "duplicate", "null", "malformed", "provider error", "oversized", "canceled", "expired", "backward", "initial canceled", "initial expired", "project", "captured name", "captured address"} {
		t.Run(fault, func(t *testing.T) {
			var fields map[string]any
			if json.Unmarshal(done, &fields) != nil {
				t.Fatal("fixture")
			}
			fields["status"], fields["progress"] = "RUNNING", 50
			delete(fields, "endTime")
			initial, _ := json.Marshal(fields)
			submission, err := parseAddressSubmission(initial, target, dispatched, received)
			if err != nil {
				t.Fatal(err)
			}

			if fault == "captured name" {
				submission.operationName = "operation-foreign"
			}
			if fault == "captured address" {
				submission.addressName = "foreign-address"
			}
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			if fault == "legacy" {
				c.googleIdentity = nil
				installIdentitySnapshotSDK(t, c, sdk, "none")
				scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example-address", string(initial), string(done))
			}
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
				if calls > 4 || (calls > 2 && fault != "repeated") || req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/operations/operation-example-address" || req.URL.Query().Get("fields") != googleRegionalOperationFields || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unscoped/retried polling read")
				}
				body, status := string(initial), 200
				if calls == 1 && fault == "first denied" {
					status = 403
				}
				if calls%2 == 0 {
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
						body = strings.Replace(body, `"id":"9005"`, `"id":"3999"`, 1)
					case "name":
						body = strings.ReplaceAll(body, "operation-example-address", "operation-foreign")
					case "target":
						body = strings.Replace(body, `"targetId":"5001"`, `"targetId":"2999"`, 1)
					case "request":
						body = strings.Replace(body, target.RequestID, "22222222-2222-4333-8444-555555555555", 1)
					case "scope":
						body = strings.ReplaceAll(body, "us-central1", "us-east1")
					case "insert time":
						body = strings.Replace(body, dispatched.Format(time.RFC3339Nano), dispatched.Add(250*time.Millisecond).Format(time.RFC3339Nano), 1)
					case "start time":
						body = strings.Replace(body, dispatched.Add(500*time.Millisecond).Format(time.RFC3339Nano), dispatched.Add(750*time.Millisecond).Format(time.RFC3339Nano), 1)
					case "action":
						body = strings.Replace(body, `"operationType":"insert"`, `"operationType":"delete"`, 1)
					case "unknown":
						body = `{"unknown":true,` + body[1:]
					case "duplicate":
						body = `{"id":"9005",` + body[1:]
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
			got, err := c.waitOriginalAddressOperation(ctx, submission, project, until, time.Millisecond)
			if fault == "repeated" {
				first := bytes.Clone(got)
				got, err = c.waitOriginalAddressOperation(ctx, submission, project, until, time.Millisecond)
				if !bytes.Equal(first, got) {
					t.Fatal("original operation byte continuity")
				}
			}
			if fault == "none" || fault == "repeated" || fault == "legacy" {
				var b bytes.Buffer
				if json.Indent(&b, done, "", "  ") != nil {
					t.Fatal("fixture")
				}
				b.WriteByte('\n')
				expected := b.Bytes()
				if fault == "legacy" {
					expected = done
				}
				if err != nil || !bytes.Equal(got, expected) {
					t.Fatal("original completed operation bytes", err)
				}
			} else if err == nil || len(got) != 0 || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe polling result", err)
			}
			want := 2
			if fault == "repeated" {
				want = 4
			}
			if fault == "first denied" {
				want = 1
			}
			if fault == "initial canceled" || fault == "initial expired" || fault == "project" || fault == "legacy" || fault == "captured name" || fault == "captured address" {
				want = 0
			}
			if calls != want {
				t.Fatal("poll reused, retried or bypassed precondition", calls, want)
			}
			log := strings.Join(providerCommandLog(t, sdk), "\n")
			if fault == "legacy" {
				if strings.Count(log, "operations describe operation-example-address") != 2 {
					t.Fatal("legacy poll freshness")
				}
			} else if strings.Contains(log, "compute ") {
				t.Fatal("legacy fallback or mutation")
			}
			if strings.Contains(log, " create ") || strings.Contains(log, " delete ") {
				t.Fatal("poll mutation")
			}
		})
	}
}
