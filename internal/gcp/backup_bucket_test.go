// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func backupBucketFixture(t *testing.T, class string) (BackupDenyRequest, control.BucketDescriptor, map[string]any) {
	t.Helper()
	r := backupDenyFixture(t, class)
	target, err := backupTarget(r)
	if err != nil {
		t.Fatal(err)
	}
	original := control.BucketDescriptor{Identity: control.BucketIdentity{Project: r.Configuration.Project(), Name: target.bucket, Location: target.location}, Generation: 1234567890123456, TimeCreated: time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)}
	wire := map[string]any{"name": target.bucket, "projectNumber": r.ProjectNumber, "generation": "1234567890123456", "metageneration": "3", "timeCreated": "2026-09-18T00:00:00Z", "updated": "2026-09-18T00:00:01Z", "location": strings.ToUpper(target.location), "locationType": "region", "storageClass": "STANDARD", "etag": "fictional-etag", "iamConfiguration": map[string]any{"publicAccessPrevention": "enforced", "uniformBucketLevelAccess": map[string]any{"enabled": true}}, "softDeletePolicy": map[string]any{"retentionDurationSeconds": "2592000", "effectiveTime": "2026-09-18T00:00:00Z"}}
	// The pinned SDK raw response includes this deprecated alias as well.
	wire["iamConfiguration"].(map[string]any)["bucketPolicyOnly"] = map[string]any{"enabled": true}
	if class == BackupDR {
		wire["versioning"] = map[string]any{"enabled": true}
		wire["lifecycle"] = map[string]any{"rule": []any{map[string]any{"action": map[string]any{"type": "Delete"}, "condition": map[string]any{"isLive": false, "daysSinceNoncurrentTime": 60}}}}
	}
	return r, original, wire
}

func backupBucketJSON(t *testing.T, wire map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestBackupBucketSettingsRejectReplacementAndDestructiveLifecycle(t *testing.T) {
	now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
	for _, class := range []string{BackupHome, BackupDR} {
		r, original, wire := backupBucketFixture(t, class)
		if got, err := compareBackupBucket(backupBucketJSON(t, wire), r, original, now); err != nil || got.Original != original || got.SettingsSHA256 == "" {
			t.Fatal("valid profile refused", class, err)
		}
	}
	for _, fault := range []string{"replacement", "project", "location", "future", "public", "uniform", "contradictory alias", "soft delete", "locked", "default hold", "billing", "missing versioning", "current deletion", "young history", "age from creation", "extra rule", "null", "alias", "unknown"} {
		t.Run(fault, func(t *testing.T) {
			r, original, w := backupBucketFixture(t, BackupDR)
			iam := w["iamConfiguration"].(map[string]any)
			rules := w["lifecycle"].(map[string]any)["rule"].([]any)
			condition := rules[0].(map[string]any)["condition"].(map[string]any)
			switch fault {
			case "replacement":
				w["generation"] = "1234567890123457"
			case "project":
				w["projectNumber"] = "999999999"
			case "location":
				w["location"] = "EU"
			case "future":
				w["updated"] = "2027-01-01T00:00:00Z"
			case "public":
				iam["publicAccessPrevention"] = "inherited"
			case "uniform":
				iam["uniformBucketLevelAccess"] = map[string]any{"enabled": false}
			case "contradictory alias":
				iam["bucketPolicyOnly"] = map[string]any{"enabled": false}
			case "soft delete":
				w["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": "604800"}
			case "locked":
				w["retentionPolicy"] = map[string]any{"retentionPeriod": "31536000", "isLocked": true}
			case "default hold":
				w["defaultEventBasedHold"] = true
			case "billing":
				w["billing"] = map[string]any{"requesterPays": true}
			case "missing versioning":
				delete(w, "versioning")
			case "current deletion":
				condition["isLive"] = true
			case "young history":
				condition["daysSinceNoncurrentTime"] = 59
			case "age from creation":
				delete(condition, "daysSinceNoncurrentTime")
				condition["age"] = 60
			case "extra rule":
				w["lifecycle"].(map[string]any)["rule"] = append(rules, rules[0])
			case "null":
				w["versioning"] = nil
			case "alias":
				w["Name"] = w["name"]
				delete(w, "name")
			case "unknown":
				condition["futureFeature"] = true
			}
			got, err := compareBackupBucket(backupBucketJSON(t, w), r, original, now)
			if err == nil || got != (BackupBucketObservation{}) {
				t.Fatal("unsafe bucket accepted", fault)
			}
		})
	}
}

func TestBackupBucketReadBracketsOriginalGeneration(t *testing.T) {
	for _, fault := range []string{"none", "replaced after read", "settings drift", "permission denied"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
			client.clock = func() time.Time { return now }
			r, original, w := backupBucketFixture(t, BackupDR)
			r.ProjectNumber = "123456789"
			w["projectNumber"] = r.ProjectNumber
			key := "storage_buckets_describe_gs:__" + original.Identity.Name
			first := string(backupBucketJSON(t, w))
			switch fault {
			case "replaced after read":
				w["generation"] = "1234567890123457"
			case "settings drift":
				w["metageneration"] = "4"
			}
			if fault == "permission denied" {
				scriptResponse(t, sdk, key, first, 1)
			} else {
				scriptResponseSequence(t, sdk, key, first, string(backupBucketJSON(t, w)))
			}
			got, err := client.ObserveBackupBucket(context.Background(), "operator@example.invalid", r, original)
			if (err == nil) != (fault == "none") {
				t.Fatal("bucket read mismatch", fault, err)
			}
			if fault != "none" && got != (BackupBucketObservation{}) {
				t.Fatal("failure returned evidence")
			}
			commands, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if err != nil {
				t.Fatal(err)
			}
			text := string(commands)
			for _, verb := range []string{" create ", " update ", " delete "} {
				if strings.Contains(text, verb) {
					t.Fatal("observer mutated cloud")
				}
			}
			// Both bracket reads are raw JSON API metadata with the exact projection.
			bracket := "storage buckets describe gs://" + original.Identity.Name + " --format=" + backupBucketProjection
			if fault == "none" && (strings.Count(text, "storage buckets describe ") != 2 || strings.Count(text, bracket) != 2 || got.ObservedAt != now) {
				t.Fatal("missing raw metadata bracket")
			}
		})
	}
}

func TestBackupBucketRejectsHomeLifecycleAndMalformedIdentity(t *testing.T) {
	now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
	r, original, w := backupBucketFixture(t, BackupHome)
	raw := backupBucketJSON(t, w)
	for _, bad := range [][]byte{[]byte("null"), append(append([]byte{}, raw...), []byte(" {}")...), []byte(strings.Replace(string(raw), `"name":`, `"name":"duplicate", "name":`, 1))} {
		if _, err := compareBackupBucket(bad, r, original, now); err == nil {
			t.Fatal("malformed metadata accepted")
		}
	}
	replacement := original
	replacement.Generation++
	if _, err := compareBackupBucket(raw, r, replacement, now); err == nil {
		t.Fatal("replacement receipt accepted")
	}
	_, _, dr := backupBucketFixture(t, BackupDR)
	w["lifecycle"] = dr["lifecycle"]
	if _, err := compareBackupBucket(backupBucketJSON(t, w), r, original, now); err == nil {
		t.Fatal("home automatic deletion accepted")
	}
}
