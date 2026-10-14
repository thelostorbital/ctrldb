// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func growthAvailabilityFixture(t *testing.T) (*diskGrowthSource, *diskGrowthRecovery, retentionStorage, []byte, time.Time) {
	t.Helper()
	source, op, now := growthRecoveryFixture(t)
	r, err := readDiskGrowthRecovery(source, op, now)
	if err != nil {
		t.Fatal(err)
	}
	target := r.storageTarget(source)
	s := retentionStorage{retentionStorageTarget: target, Schema: "RetentionStorageV1", BucketState: retentionBucket{Name: target.Bucket, Generation: target.Generation, ProjectNumber: target.ProjectNumber, Metageneration: "1", CreatedAt: target.CreatedAt, Location: r.bucket.Identity.Location, StorageClass: "STANDARD", SoftDeleteSeconds: "2592000"}, SoftDeletedComplete: true}
	for _, o := range r.originalObjects {
		s.Objects = append(s.Objects, retentionObject{Name: o.Name, Size: o.Size, CRC32C: o.CRC32C, Generation: o.Generation, Metageneration: "1", TimeCreated: o.TimeCreated.Format(time.RFC3339Nano), StorageClass: "STANDARD"})
	}
	metadata, _ := growthRecoveryMetadata(t, r.review, r.replica)
	if _, err := parseRetentionStorage(growthSourceJSON(t, s), target, now); err != nil {
		t.Fatal("fresh storage fixture", err)
	}
	return source, r, s, metadata, now
}

func TestDiskGrowthAvailabilityReadsRehearsedGenerationsAndRejectsDrift(t *testing.T) {
	source, r, snapshot, metadata, now := growthAvailabilityFixture(t)
	for _, fault := range []string{"none", "foreign bucket", "replacement metadata", "missing data", "replacement data", "noncurrent data", "changed crc", "changed creation", "missing chunk", "storage drift", "bucket drift", "metadata corruption", "metadata error", "storage error", "stale", "expiry during metadata", "cancel metadata", "source custody", "rehearsal custody", "unrelated add"} {
		t.Run(fault, func(t *testing.T) {
			at := now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "stale" {
				at = r.validUntil
			}
			var path string
			var original []byte
			corrupt := func(dir, name string) {
				path = filepath.Join(dir, name)
				var err error
				original, err = os.ReadFile(path)
				if err != nil || os.WriteFile(path, []byte(`{}`), 0600) != nil {
					t.Fatal("custody fault", err)
				}
			}
			defer func() {
				if path != "" && os.WriteFile(path, original, 0600) != nil {
					t.Fatal("restore custody fixture")
				}
			}()
			storageCalls, metadataCalls := 0, 0
			var delivered []byte
			reads := growthAvailabilityReads{
				storage: func(ctx context.Context, target retentionStorageTarget) (retentionStorage, error) {
					storageCalls++
					if target != r.storageTarget(source) || ctx.Err() != nil {
						t.Fatal("wrong original bucket or canceled read")
					}
					s := snapshot
					s.Objects = append([]retentionObject(nil), snapshot.Objects...)
					switch fault {
					case "foreign bucket":
						s.BucketState.Generation = "999"
					case "replacement metadata":
						s.Objects[0].Generation = "999"
					case "missing data":
						s.Objects = append(s.Objects[:1], s.Objects[2:]...)
					case "replacement data":
						s.Objects[1].Generation = "999"
					case "noncurrent data":
						s.Objects[1].TimeDeleted = now.Add(-time.Second).Format(time.RFC3339Nano)
					case "changed crc":
						s.Objects[1].CRC32C = "AQAAAA=="
					case "changed creation":
						s.Objects[1].TimeCreated = now.Add(-time.Minute).Format(time.RFC3339Nano)
					case "missing chunk":
						s.Objects = s.Objects[:2]
					case "storage error":
						return retentionStorage{}, errors.New("unavailable")
					case "rehearsal custody":
						corrupt(r.records.directory.Path(), "restore-host-session-"+r.review.OperationID+".storage-protection.json")
					}
					if storageCalls == 2 {
						switch fault {
						case "storage drift":
							s.Objects[1].Metageneration = "2"
						case "bucket drift":
							s.BucketState.Metageneration = "2"
						case "unrelated add":
							extra := s.Objects[1]
							extra.Name = "zz-unrelated/new-backup"
							s.Objects = append(s.Objects, extra)
						}
					}
					return parseRetentionStorage(growthSourceJSON(t, s), target, at)
				},
				metadata: func(ctx context.Context, o RestoreObject) ([]byte, error) {
					metadataCalls++
					if o != r.originalObjects[0] || ctx.Err() != nil {
						t.Fatal("metadata read was not pinned to the rehearsed generation")
					}
					delivered = bytes.Clone(metadata)
					switch fault {
					case "metadata corruption":
						delivered[0] = '!'
					case "metadata error":
						return delivered, errors.New("unavailable")
					case "expiry during metadata":
						at = now.Add(time.Minute)
					case "cancel metadata":
						cancel()
					case "source custody":
						corrupt(source.directory.Path(), "deployment-backup-"+source.approval.Scope().OperationID+"-backup.result.json")
					}
					return delivered, nil
				},
			}
			got, err := observeGrowthAvailability(ctx, source, r, func() time.Time { return at }, time.Minute, reads)
			ok := fault == "none" || fault == "unrelated add"
			if (err == nil) != ok {
				t.Fatal("availability result", got, err)
			}
			if ok && (storageCalls != 2 || metadataCalls != 1 || len(got.Route.Files) != 3 || got.RecoverySHA256 != r.digest || !storageSHA256Pattern.MatchString(got.SourceSHA256) || !got.ObservedAt.Equal(now) || !got.ValidUntil.Equal(now.Add(time.Minute))) {
				t.Fatal("incomplete fresh evidence", got)
			}
			if fault == "stale" && storageCalls+metadataCalls != 0 {
				t.Fatal("expired rehearsal caused provider reads")
			}
			if !bytes.Equal(delivered, make([]byte, len(delivered))) {
				t.Fatal("metadata buffer retained after observation")
			}
		})
	}
}

func TestDiskGrowthAvailabilityPITRIncrementGap(t *testing.T) {
	_, r, snapshot, metadata, now := growthAvailabilityFixture(t)
	if _, err := selectGrowthRecoveryRoute(r, snapshot, metadata, now); err != nil {
		t.Fatal("complete route", err)
	}
	// A one-increment gap at the base cannot be hidden by matching seconds.
	copy := *r
	copy.originalObjects = append([]RestoreObject(nil), r.originalObjects...)
	old := snapshot.Objects[2].Name
	newName := strings.Replace(old, "-0.", "-1.", 1)
	snapshot.Objects[2].Name = newName
	copy.originalObjects[2].Name = newName
	if _, err := selectGrowthRecoveryRoute(&copy, snapshot, metadata, now); err == nil {
		t.Fatal("one-increment PITR gap accepted")
	}
	var m retentionPBMMetadata
	if json.Unmarshal(metadata, &m) != nil {
		t.Fatal("metadata fixture")
	}
	m.Last.I, m.Replsets[0].Last.I = 1, 1
	metadata, snapshot.Objects[0] = retentionMetadataBytes(t, m, snapshot.Objects[0])
	copy.originalObjects[0].Size, copy.originalObjects[0].CRC32C = snapshot.Objects[0].Size, snapshot.Objects[0].CRC32C
	copy.base.Increment = 1
	if _, err := selectGrowthRecoveryRoute(&copy, snapshot, metadata, now); err != nil {
		t.Fatal("matching PITR increment refused", err)
	}
}

func TestDiskGrowthAvailabilityRejectsExternalMetadataPaths(t *testing.T) {
	_, r, snapshot, metadata, now := growthAvailabilityFixture(t)
	for _, fault := range []string{"dump outside", "oplog outside", "traversal", "missing dump"} {
		t.Run(fault, func(t *testing.T) {
			copy := *r
			copy.originalObjects = append([]RestoreObject(nil), r.originalObjects...)
			s := snapshot
			s.Objects = append([]retentionObject(nil), snapshot.Objects...)
			var m retentionPBMMetadata
			if json.Unmarshal(metadata, &m) != nil {
				t.Fatal("metadata fixture")
			}
			switch fault {
			case "dump outside":
				m.Replsets[0].BackupName = "another-backup/metadata.json"
			case "oplog outside":
				m.Replsets[0].OplogName = "another-backup/oplog"
			case "traversal":
				m.Replsets[0].OplogName = r.review.Backup.Name + "/" + r.replica + "/../../another-backup/oplog"
			case "missing dump":
				m.Replsets[0].BackupName += ".missing"
			}
			// Keep metadata integrity valid to test path semantics, not its CRC.
			raw, object := retentionMetadataBytes(t, m, s.Objects[0])
			s.Objects[0] = object
			copy.originalObjects[0].Size, copy.originalObjects[0].CRC32C = object.Size, object.CRC32C
			if _, err := selectGrowthRecoveryRoute(&copy, s, raw, now); err == nil {
				t.Fatal("metadata referenced an unavailable path")
			}
		})
	}
}
