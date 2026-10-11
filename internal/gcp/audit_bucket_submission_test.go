// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func auditBucketSubmissionFixture(t *testing.T) (*ReadClient, string, auditBucketSubmission, map[string]any) {
	t.Helper()
	c, sdk, a, _, w := deploymentControlAccessFixture(t)
	plan, err := provision.Parse(a.PlanJSON())
	if err != nil {
		t.Fatal(err)
	}
	request, err := plan.AuditBucketRequest(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	target := sdkAuditBucketInsertTarget{Account: a.Scope().Account, Project: request.Project, Body: request.Body}
	var body provisionedControlBucketBody
	if json.Unmarshal(request.Body, &body) != nil {
		t.Fatal("audit request")
	}
	w["name"] = body.Name
	created := fixedClock().Add(2 * time.Second)
	w["timeCreated"] = created.Format(time.RFC3339Nano)
	w["updated"] = created.Format(time.RFC3339Nano)
	w["metageneration"] = "1"
	w["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": "0", "effectiveTime": created.Format(time.RFC3339Nano)}
	s, err := parseAuditBucketSubmission(backupBucketJSON(t, w), target, "123456789", fixedClock().Add(time.Second), fixedClock().Add(3*time.Second))
	if err != nil {
		t.Fatal("original insertion fixture", err)
	}
	c.clock = func() time.Time { return fixedClock().Add(4 * time.Second) }
	return c, sdk, s, w
}

func TestAuditBucketSubmissionBindsOriginalResponse(t *testing.T) {
	_, _, original, wire := auditBucketSubmissionFixture(t)
	baseline := backupBucketJSON(t, wire)
	for _, fault := range []string{"none", "project", "name", "generation", "created before dispatch", "created after receipt", "updated after receipt", "labels", "versioning", "retention", "duplicate", "unknown", "trailing", "null", "bad target", "reversed window", "unbounded window", "missing number", "soft delete enabled", "soft delete omitted", "lifecycle", "public", "uniform"} {
		t.Run(fault, func(t *testing.T) {
			var w map[string]any
			if json.Unmarshal(baseline, &w) != nil {
				t.Fatal("fixture")
			}
			target := original.target
			target.Body = append([]byte(nil), target.Body...)
			number := original.projectNumber
			start, end := original.dispatchedAt, original.receivedAt
			switch fault {
			case "project":
				w["projectNumber"] = "987654321"
			case "name":
				w["name"] = "foreign-bucket"
			case "generation":
				w["generation"] = "0"
			case "created before dispatch":
				w["timeCreated"] = start.Add(-time.Nanosecond).Format(time.RFC3339Nano)
			case "created after receipt":
				w["timeCreated"] = end.Add(time.Nanosecond).Format(time.RFC3339Nano)
			case "updated after receipt":
				w["updated"] = end.Add(time.Nanosecond).Format(time.RFC3339Nano)
			case "labels":
				w["labels"] = map[string]any{"managed-by": "foreign"}
			case "versioning":
				delete(w, "versioning")
			case "retention":
				w["retentionPolicy"] = map[string]any{"retentionPeriod": "31536000", "isLocked": true}
			case "unknown":
				w["unexpected"] = true
			case "bad target":
				target.Account = ""
			case "reversed window":
				end = start.Add(-time.Second)
			case "unbounded window":
				end = start.Add(sdkCallTimeout + time.Second)
			case "missing number":
				number = ""
			case "soft delete enabled":
				w["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": "604800"}
			case "soft delete omitted":
				delete(w, "softDeletePolicy")
			case "lifecycle":
				w["lifecycle"] = map[string]any{"rule": []any{map[string]any{"action": map[string]any{"type": "Delete"}}}}
			case "public":
				w["iamConfiguration"].(map[string]any)["publicAccessPrevention"] = "inherited"
			case "uniform":
				w["iamConfiguration"].(map[string]any)["uniformBucketLevelAccess"] = map[string]any{"enabled": false}
			}
			raw := backupBucketJSON(t, w)
			switch fault {
			case "duplicate":
				raw = append([]byte(`{"name":"foreign",`), raw[1:]...)
			case "trailing":
				raw = append(raw, []byte(`{}`)...)
			case "null":
				raw = []byte(`null`)
			}
			got, err := parseAuditBucketSubmission(raw, target, number, start, end)
			if fault != "none" {
				if err == nil || got.response != nil {
					t.Fatal("bad insertion accepted")
				}
				return
			}
			if err != nil || !got.valid() || got.original != original.original || string(got.response) != string(raw) {
				t.Fatal("original identity/response lost", err)
			}
			raw[0] = '!'
			target.Body[0] = '!'
			if !got.valid() {
				t.Fatal("caller changed submission")
			}
		})
	}
	// Reparse catches altered in-memory identity/settings before any readback.
	changed := original
	changed.original.Generation++
	if changed.valid() {
		t.Fatal("changed identity accepted")
	}
}

func TestAuditBucketReadbackRejectsReplacementAndDrift(t *testing.T) {
	for _, fault := range []string{"none", "UTC spelling", "first replacement", "second replacement", "metadata drift", "labels drift", "project drift", "provider failure", "expired", "clock regression", "canceled", "corrupt submission"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, s, w := auditBucketSubmissionFixture(t)
			c.evidenceTTL = 30 * time.Second
			key := "storage_buckets_describe_gs:__" + s.original.Identity.Name
			baseline := string(backupBucketJSON(t, w))
			scriptResponse(t, sdk, key, baseline, 0)
			switch fault {
			case "UTC spelling":
				alternate := strings.ReplaceAll(baseline, "Z\"", "+00:00\"")
				scriptResponseSequence(t, sdk, key, alternate, baseline)
			case "first replacement":
				w["generation"] = "1234567890123457"
				scriptResponse(t, sdk, key, string(backupBucketJSON(t, w)), 0)
			case "second replacement":
				w["generation"] = "1234567890123457"
				scriptResponseSequence(t, sdk, key, baseline, string(backupBucketJSON(t, w)))
			case "metadata drift":
				w["metageneration"] = "2"
				scriptResponseSequence(t, sdk, key, baseline, string(backupBucketJSON(t, w)))
			case "labels drift":
				w["labels"].(map[string]string)["ctrldb-review"] = strings.Repeat("f", 40)
				scriptResponseSequence(t, sdk, key, baseline, string(backupBucketJSON(t, w)))
			case "project drift":
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
			case "provider failure":
				scriptResponse(t, sdk, key, "SYNTHETIC_SECRET", 1)
			case "expired":
				c.clock = func() time.Time { return s.receivedAt.Add(c.evidenceTTL) }
			case "clock regression":
				n := 0
				c.clock = func() time.Time {
					n++
					if n > 1 {
						return s.receivedAt
					}
					return s.receivedAt.Add(time.Second)
				}
			case "corrupt submission":
				s.original.Generation++
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			count := len(commandLog(t, sdk))
			raw, until, err := c.verifySubmittedAuditBucket(ctx, s)
			if fault == "none" || fault == "UTC spelling" {
				if err != nil || len(raw) == 0 || !until.Equal(s.receivedAt.Add(c.evidenceTTL)) {
					t.Fatal("readback failed", err)
				}
				var receipt struct {
					OriginalResponse []byte
					Observations     [][]byte
				}
				if json.Unmarshal(raw, &receipt) != nil || string(receipt.OriginalResponse) != string(s.response) || len(receipt.Observations) != 2 {
					t.Fatal("original/observed evidence lost")
				}
			} else if err == nil || len(raw) != 0 || !until.IsZero() {
				t.Fatal("unsafe readback accepted")
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider text leaked")
			}
			calls := commandLog(t, sdk)[count:]
			if (fault == "expired" || fault == "canceled" || fault == "corrupt submission") && len(calls) != 0 {
				t.Fatal("invalid input dispatched")
			}
			for _, call := range calls {
				if strings.Contains(call, " create ") || strings.Contains(call, " delete ") || strings.Contains(call, " update ") {
					t.Fatal("readback mutated infrastructure")
				}
			}
		})
	}
}
