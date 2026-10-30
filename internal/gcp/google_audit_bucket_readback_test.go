// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleAuditBucketReadback(t *testing.T) {
	for _, fault := range []string{"none", "first replacement", "second replacement", "metadata drift", "labels drift", "labels alias", "null labels", "null label value", "duplicate label", "missing labels", "unknown", "project drift", "forbidden", "absent", "quota", "unavailable", "expired", "canceled", "corrupt submission", "soft delete enabled", "soft delete omitted", "versioning", "public", "historical", "extended deadline"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, s, wire := auditBucketSubmissionFixture(t)
			c.evidenceTTL = 30 * time.Second
			readback := c.verifySubmittedAuditBucket
			if fault == "historical" || fault == "extended deadline" {
				now := s.receivedAt.Add(time.Hour)
				c.clock = func() time.Time { return now }
				deadline := now.Add(c.evidenceTTL)
				if fault == "extended deadline" {
					deadline = deadline.Add(time.Nanosecond)
				}
				readback = func(ctx context.Context, submission auditBucketSubmission) ([]byte, time.Time, error) {
					return c.verifyAuditBucketReadback(ctx, submission, deadline)
				}
			}
			baseline := backupBucketJSON(t, wire)
			var expected []byte
			if fault == "none" || fault == "historical" {
				scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+s.original.Identity.Name, string(baseline), 0)
				var err error
				expected, _, err = readback(context.Background(), s)
				if err != nil {
					t.Fatal("legacy baseline", err)
				}
			}
			user, _ := json.Marshal(map[string]any{"email": s.target.Account, "verified_email": true})
			r, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
			base := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				response := func(raw []byte, status int) (*http.Response, error) {
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(raw)), Request: req}, nil
				}
				if req.URL.Host != "storage.googleapis.com" {
					if fault == "project drift" && calls == 2 && req.URL.Host == "cloudresourcemanager.googleapis.com" {
						return response([]byte(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321")), 200)
					}
					return base.RoundTrip(req)
				}
				calls++
				if calls > 2 {
					t.Fatal("unexpected replay")
				}
				if req.Method != "GET" || req.URL.EscapedPath() != "/storage/v1/b/"+s.original.Identity.Name || req.URL.Query().Get("fields") != bucketMetadataFields()+",labels" || len(req.URL.Query()) != 3 || req.Header.Get("X-Goog-User-Project") != s.target.Project {
					t.Fatal("wrong readback request")
				}
				raw := string(baseline)
				status := 200
				switch fault {
				case "soft delete enabled":
					wire["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": "604800"}
					raw = string(backupBucketJSON(t, wire))
				case "soft delete omitted":
					delete(wire, "softDeletePolicy")
					raw = string(backupBucketJSON(t, wire))
				case "versioning":
					delete(wire, "versioning")
					raw = string(backupBucketJSON(t, wire))
				case "public":
					wire["iamConfiguration"].(map[string]any)["publicAccessPrevention"] = "inherited"
					raw = string(backupBucketJSON(t, wire))
				case "first replacement":
					wire["generation"] = "1234567890123457"
					raw = string(backupBucketJSON(t, wire))
				case "second replacement":
					if calls == 2 {
						wire["generation"] = "1234567890123457"
						raw = string(backupBucketJSON(t, wire))
					}
				case "metadata drift":
					if calls == 2 {
						wire["metageneration"] = "2"
						raw = string(backupBucketJSON(t, wire))
					}
				case "labels drift":
					if calls == 2 {
						wire["labels"] = map[string]string{"managed-by": "foreign"}
						raw = string(backupBucketJSON(t, wire))
					}
				case "labels alias":
					raw = strings.Replace(raw, `"labels":`, `"Labels":`, 1)
				case "null labels":
					wire["labels"] = nil
					raw = string(backupBucketJSON(t, wire))
				case "null label value":
					wire["labels"] = map[string]any{"managed-by": nil}
					raw = string(backupBucketJSON(t, wire))
				case "duplicate label":
					raw = strings.Replace(raw, `"labels":{`, `"labels":{"managed-by":"a","managed-by":"b",`, 1)
				case "missing labels":
					delete(wire, "labels")
					raw = string(backupBucketJSON(t, wire))
				case "unknown":
					raw = strings.Replace(raw, `"name":`, `"extra":true,"name":`, 1)
				case "forbidden":
					status = 403
				case "absent":
					status = 404
				case "quota":
					status = 429
				case "unavailable":
					status = 503
				}
				return response([]byte(raw), status)
			})
			c.googleIdentity = r
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "expired":
				c.clock = func() time.Time { return s.receivedAt.Add(c.evidenceTTL) }
			case "canceled":
				cancel()
			case "corrupt submission":
				s.original.Generation++
			}
			before := len(commandLog(t, sdk))
			got, until, err := readback(ctx, s)
			if fault == "none" || fault == "historical" {
				wantUntil := s.receivedAt.Add(c.evidenceTTL)
				if fault == "historical" {
					wantUntil = c.clock().Add(c.evidenceTTL)
				}
				if err != nil || !bytes.Equal(got, expected) || !until.Equal(wantUntil) {
					t.Fatal("canonical creation evidence changed", err)
				}
			} else if err == nil || len(got) != 0 || !until.IsZero() {
				t.Fatal("unsafe creation readback accepted", fault)
			}
			expectedCalls := 1
			switch fault {
			case "none", "historical", "second replacement", "metadata drift", "labels drift", "project drift":
				expectedCalls = 2
			case "expired", "canceled", "corrupt submission", "extended deadline":
				expectedCalls = 0
			}
			if calls != expectedCalls {
				t.Fatal("unexpected dispatch count", calls, expectedCalls)
			}
			for _, command := range commandLog(t, sdk)[before:] {
				if strings.Contains(command, "storage buckets describe") || strings.Contains(command, " create ") || strings.Contains(command, " delete ") || strings.Contains(command, " update ") {
					t.Fatal("legacy read or mutation dispatched")
				}
			}
		})
	}
}
