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

func TestGoogleInstanceDeletionOperationPolling(t *testing.T) {
	target, completed, dispatched, received := instanceDeletionFixture(t)
	for _, fault := range []string{"none", "legacy", "first denied", "denied", "absent", "quota", "unavailable", "id", "target", "request", "zone", "insert time", "start time", "unknown", "duplicate", "null", "malformed", "provider error", "oversized", "canceled", "expired", "backward", "initial canceled", "initial expired", "project", "unbounded", "interval", "submission"} {
		t.Run(fault, func(t *testing.T) {
			var fields map[string]any
			if json.Unmarshal(completed, &fields) != nil {
				t.Fatal("fixture")
			}
			done := bytes.Clone(completed)
			fields["status"] = "RUNNING"
			fields["progress"] = 0
			delete(fields, "endTime")
			initial, _ := json.Marshal(fields)
			submitted, err := parseInstanceDeletionSubmission(initial, target, dispatched, received)
			if err != nil {
				t.Fatal(err)
			}

			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			if fault == "legacy" {
				c.googleIdentity = nil
				installIdentitySnapshotSDK(t, c, sdk, "none")
				scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", string(initial), string(done))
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
			interval := time.Millisecond
			if fault == "unbounded" {
				until = received.Add(16 * time.Minute)
			}
			if fault == "interval" {
				interval = 2 * time.Second
			}
			if fault == "submission" {
				submitted.operationID = "3999"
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
			got, err := c.waitOriginalInstanceDeletionOperation(ctx, submitted, project, until, interval)
			if fault == "none" || fault == "legacy" {
				expected := done
				if fault == "none" {
					var b bytes.Buffer
					if json.Indent(&b, done, "", "  ") != nil {
						t.Fatal("fixture")
					}
					b.WriteByte('\n')
					expected = b.Bytes()
				}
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
			if fault == "initial canceled" || fault == "initial expired" || fault == "project" || fault == "unbounded" || fault == "interval" || fault == "submission" || fault == "legacy" {
				want = 0
			}
			if calls != want {
				t.Fatal("poll reused, retried or bypassed precondition", calls, want)
			}
			log := strings.Join(providerCommandLog(t, sdk), "\n")
			if fault == "legacy" {
				if strings.Count(log, "operations describe operation-example") != 2 {
					t.Fatal("legacy poll freshness")
				}
			} else if strings.Contains(log, "compute operations") {
				t.Fatal("legacy fallback")
			}
			if strings.Contains(log, " create ") || strings.Contains(log, " delete ") {
				t.Fatal("poll mutation")
			}
		})
	}
}

func TestGoogleDiskDeletionOperationPolling(t *testing.T) {
	target, completed, dispatched, received := diskDeletionFixture(t)
	for _, fault := range []string{"none", "legacy", "first denied", "denied", "absent", "quota", "unavailable", "id", "target", "request", "zone", "insert time", "start time", "unknown", "duplicate", "null", "malformed", "provider error", "oversized", "canceled", "expired", "backward", "initial canceled", "initial expired", "project", "unbounded", "interval", "submission"} {
		t.Run(fault, func(t *testing.T) {
			var fields map[string]any
			if json.Unmarshal(completed, &fields) != nil {
				t.Fatal("fixture")
			}
			done := bytes.Clone(completed)
			fields["status"] = "RUNNING"
			fields["progress"] = 0
			delete(fields, "endTime")
			initial, _ := json.Marshal(fields)
			submitted, err := parseDiskDeletionSubmission(initial, target, dispatched, received)
			if err != nil {
				t.Fatal(err)
			}

			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			if fault == "legacy" {
				c.googleIdentity = nil
				installIdentitySnapshotSDK(t, c, sdk, "none")
				scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", string(initial), string(done))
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
			interval := time.Millisecond
			if fault == "unbounded" {
				until = received.Add(16 * time.Minute)
			}
			if fault == "interval" {
				interval = 2 * time.Second
			}
			if fault == "submission" {
				submitted.operationID = "3999"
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
			got, err := c.waitOriginalDiskDeletionOperation(ctx, submitted, project, until, interval)
			if fault == "none" || fault == "legacy" {
				expected := done
				if fault == "none" {
					var b bytes.Buffer
					if json.Indent(&b, done, "", "  ") != nil {
						t.Fatal("fixture")
					}
					b.WriteByte('\n')
					expected = b.Bytes()
				}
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
			if fault == "initial canceled" || fault == "initial expired" || fault == "project" || fault == "unbounded" || fault == "interval" || fault == "submission" || fault == "legacy" {
				want = 0
			}
			if calls != want {
				t.Fatal("poll reused, retried or bypassed precondition", calls, want)
			}
			log := strings.Join(providerCommandLog(t, sdk), "\n")
			if fault == "legacy" {
				if strings.Count(log, "operations describe operation-example") != 2 {
					t.Fatal("legacy poll freshness")
				}
			} else if strings.Contains(log, "compute operations") {
				t.Fatal("legacy fallback")
			}
			if strings.Contains(log, " create ") || strings.Contains(log, " delete ") {
				t.Fatal("poll mutation")
			}
		})
	}
}
