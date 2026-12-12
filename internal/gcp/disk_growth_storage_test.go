// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

func growthStorageFixture() (growthStorageTarget, growthStorageSnapshot, time.Time) {
	original, _, now := retentionStorageFixture()
	target := growthStorageTarget{original, "staging/"}
	bucket := growthStorageBucket{Name: target.Bucket, ProjectNumber: target.ProjectNumber, Generation: target.Generation, Metageneration: "1", CreatedAt: target.CreatedAt}
	object := RestoreObject{Bucket: target.Bucket, Name: "staging/backup", Size: "10", CRC32C: "AAAAAA==", Generation: "123", TimeCreated: now.Add(-time.Hour)}
	return target, growthStorageSnapshot{target, "GrowthRecoveryStorageV1", bucket, []RestoreObject{object}}, now
}

func TestDiskGrowthStorageSupportsRehearsalObjectLimit(t *testing.T) {
	target, s, now := growthStorageFixture()
	object := s.Objects[0]
	s.Objects = make([]RestoreObject, restoreMaxCopyObjects)
	for i := range s.Objects {
		s.Objects[i] = object
		s.Objects[i].Name = fmt.Sprintf("staging/backup/%05d", i)
	}
	raw := growthSourceJSON(t, s)
	got, err := parseGrowthStorage(raw, target, now)
	if err != nil || len(got.Objects) != restoreMaxCopyObjects {
		t.Fatal("supported rehearsal size rejected", len(raw), err)
	}
	object.Name = "staging/backup/extra"
	s.Objects = append(s.Objects, object)
	if _, err := parseGrowthStorage(growthSourceJSON(t, s), target, now); err == nil {
		t.Fatal("unbounded recovery listing accepted")
	}
}

func TestDiskGrowthStorageRejectsIncompleteOrForeignObservations(t *testing.T) {
	for _, fault := range []string{"scope", "prefix", "bucket generation", "bucket nanosecond", "object bucket", "object prefix", "generation overflow", "size overflow", "crc", "future", "duplicate", "unordered", "noncurrent", "soft deleted", "unknown", "alias", "duplicate JSON", "trailing", "null objects"} {
		t.Run(fault, func(t *testing.T) {
			target, s, now := growthStorageFixture()
			switch fault {
			case "scope":
				s.Project = "another-project"
			case "prefix":
				s.Prefix = "another-prefix/"
			case "bucket generation":
				s.BucketState.Generation = "124"
			case "bucket nanosecond":
				s.BucketState.CreatedAt = "2026-10-14T01:00:00.123456788Z"
			case "object bucket":
				s.Objects[0].Bucket = "another-bucket"
			case "object prefix":
				s.Objects[0].Name = "another-prefix/backup"
			case "generation overflow":
				s.Objects[0].Generation = "18446744073709551616"
			case "size overflow":
				s.Objects[0].Size = "9223372036854775808"
			case "crc":
				s.Objects[0].CRC32C = "bad"
			case "future":
				s.Objects[0].TimeCreated = now.Add(time.Second)
			case "duplicate":
				s.Objects = append(s.Objects, s.Objects[0])
			case "unordered":
				other := s.Objects[0]
				other.Name = "staging/aaa"
				s.Objects = append(s.Objects, other)
			case "null objects":
				s.Objects = nil
			}
			raw := growthSourceJSON(t, s)
			switch fault {
			case "noncurrent":
				raw = bytes.Replace(raw, []byte(`"objects":[{`), []byte(`"objects":[{"timeDeleted":"2026-10-14T11:00:00Z",`), 1)
			case "soft deleted":
				raw = bytes.Replace(raw, []byte(`"objects":[{`), []byte(`"objects":[{"softDeleteTime":"2026-10-14T11:00:00Z",`), 1)
			case "unknown":
				raw = append([]byte(`{"unexpected":true,`), raw[1:]...)
			case "alias":
				raw = bytes.Replace(raw, []byte(`"prefix":`), []byte(`"Prefix":`), 1)
			case "duplicate JSON":
				raw = append([]byte(`{"prefix":"staging/",`), raw[1:]...)
			case "trailing":
				raw = append(raw, []byte(`{}`)...)
			}
			if _, err := parseGrowthStorage(raw, target, now); err == nil {
				t.Fatal("invalid recovery listing accepted")
			}
		})
	}
}
