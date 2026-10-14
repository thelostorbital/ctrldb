// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"testing"
	"time"
)

func retentionStorageFixture() (retentionStorageTarget, retentionStorage, time.Time) {
	created := "2026-10-14T01:00:00.123456789Z"
	target := retentionStorageTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789012", Bucket: "example-retention", Generation: "123456789", CreatedAt: created}
	bucket := retentionBucket{Name: target.Bucket, Generation: target.Generation, ProjectNumber: target.ProjectNumber, Metageneration: "1", CreatedAt: created, Location: "us-central1", StorageClass: "STANDARD", Versioning: true, SoftDeleteSeconds: "604800"}
	object := retentionObject{Name: "staging/backup", Size: "10", CRC32C: "AAAAAA==", Generation: "123", Metageneration: "1", TimeCreated: "2026-10-14T02:00:00Z", StorageClass: "STANDARD"}
	return target, retentionStorage{retentionStorageTarget: target, Schema: "RetentionStorageV1", BucketState: bucket, Objects: []retentionObject{object}, SoftDeletedComplete: true}, time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
}
func TestRetentionStoragePreservesIdentityAndBilledStates(t *testing.T) {
	target, s, now := retentionStorageFixture()
	old := s.Objects[0]
	old.Generation = "122"
	old.TimeDeleted = "2026-10-14T03:00:00Z"
	soft := s.Objects[0]
	soft.Name = "staging/deleted"
	soft.SoftDeleteTime = "2026-10-14T03:00:00Z"
	soft.HardDeleteTime = "2026-10-21T03:00:00Z"
	s.Objects = append([]retentionObject{old}, s.Objects...)
	s.Objects = append(s.Objects, soft)
	raw, _ := json.Marshal(s)
	got, err := parseRetentionStorage(raw, target, now)
	if err != nil || len(got.Objects) != 3 || got.Objects[0].live() || !got.Objects[1].live() || got.Objects[2].live() {
		t.Fatal(got, err)
	}
	got.Objects[1].Retention = retentionObjectPolicy{Mode: "Locked", RetainUntilTime: now.Add(time.Hour).Format(time.RFC3339)}
	if !got.Objects[1].held(now) || got.Objects[1].held(now.Add(time.Hour)) {
		t.Fatal("retention expiry boundary")
	}
	s.BucketState.SoftDeleteSeconds = "0"
	s.SoftDeletedComplete = false
	s.Objects = s.Objects[:2]
	raw, _ = json.Marshal(s)
	if _, err := parseRetentionStorage(raw, target, now); err != nil {
		t.Fatal("unknown soft-deleted scope rejected", err)
	}
}
func TestRetentionStorageRejectsCorruptionAndForeignScope(t *testing.T) {
	for _, fault := range []string{"project", "generation", "nanosecond", "size", "crc", "duplicate", "two-live", "future", "soft-unknown", "bad-retention", "partial", "unknown-field", "duplicate-field"} {
		t.Run(fault, func(t *testing.T) {
			target, s, now := retentionStorageFixture()
			switch fault {
			case "project":
				s.BucketState.ProjectNumber = "111"
			case "generation":
				s.BucketState.Generation = "987"
			case "nanosecond":
				s.BucketState.CreatedAt = "2026-10-14T01:00:00.123456788Z"
			case "size":
				s.Objects[0].Size = "9223372036854775808"
			case "crc":
				s.Objects[0].CRC32C = "bad"
			case "duplicate":
				s.Objects = append(s.Objects, s.Objects[0])
			case "two-live":
				other := s.Objects[0]
				other.Generation = "124"
				s.Objects = append(s.Objects, other)
			case "future":
				s.Objects[0].TimeCreated = now.Add(time.Hour).Format(time.RFC3339)
			case "soft-unknown":
				s.BucketState.SoftDeleteSeconds = "0"
				s.SoftDeletedComplete = false
				s.Objects[0].SoftDeleteTime = "2026-10-14T03:00:00Z"
				s.Objects[0].HardDeleteTime = "2026-10-21T03:00:00Z"
			case "bad-retention":
				s.Objects[0].Retention = retentionObjectPolicy{Mode: "Unknown", RetainUntilTime: "2026-10-21T03:00:00Z"}
			case "partial":
				s.Objects = nil
			}
			raw, _ := json.Marshal(s)
			if fault == "unknown-field" {
				raw = append([]byte(`{"unexpected":true,`), raw[1:]...)
			}
			if fault == "duplicate-field" {
				raw = append([]byte(`{"schema":"RetentionStorageV1",`), raw[1:]...)
			}
			if _, err := parseRetentionStorage(raw, target, now); err == nil {
				t.Fatal("unusable storage evidence accepted")
			}
		})
	}
}

func TestRetentionStorageRequiredSoftListingMustBeComplete(t *testing.T) {
	target, snapshot, now := retentionStorageFixture()
	target.RequireSoftDeleted = true
	snapshot.retentionStorageTarget = target
	snapshot.BucketState.SoftDeleteSeconds = "0"
	snapshot.Objects[0].SoftDeleteTime = "2026-10-14T03:00:00Z"
	snapshot.Objects[0].HardDeleteTime = "2026-10-21T03:00:00Z"
	raw, _ := json.Marshal(snapshot)
	if _, err := parseRetentionStorage(raw, target, now); err != nil {
		t.Fatal(err)
	}
	snapshot.SoftDeletedComplete = false
	raw, _ = json.Marshal(snapshot)
	if _, err := parseRetentionStorage(raw, target, now); err == nil {
		t.Fatal("partial required listing accepted")
	}
	snapshot.SoftDeletedComplete = true
	snapshot.RequireSoftDeleted = false
	raw, _ = json.Marshal(snapshot)
	if _, err := parseRetentionStorage(raw, target, now); err == nil {
		t.Fatal("different target accepted")
	}
}
