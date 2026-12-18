// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/pricing"
)

func TestDiskGrowthRetainedStorageCountsAllStatesAndRefusesUnpricedClasses(t *testing.T) {
	target, snapshot, now := retentionStorageFixture()
	target.RequireSoftDeleted = true
	snapshot.retentionStorageTarget = target
	profile := growthRetainedTarget{Target: target}
	profile.Profile.ResourceID, profile.Profile.Name, profile.Profile.Project, profile.Profile.Location = "audit", target.Bucket, target.Project, snapshot.BucketState.Location
	snapshot.Objects = nil
	for i := 0; i < 6; i++ {
		_, template, _ := retentionStorageFixture()
		o := template.Objects[0]
		o.Name = "historical-prefix/" + strconv.Itoa(i)
		o.Size = strconv.Itoa(i + 1)
		o.TemporaryHold = true
		if i >= 3 {
			o.StorageClass = "ARCHIVE"
		}
		switch i % 3 {
		case 1:
			o.TimeDeleted = now.Add(-time.Hour).Format(time.RFC3339Nano)
		case 2:
			o.SoftDeleteTime = now.Add(-time.Hour).Format(time.RFC3339Nano)
			o.HardDeleteTime = now.Add(time.Hour).Format(time.RFC3339Nano)
		}
		snapshot.Objects = append(snapshot.Objects, o)
	}
	b, err := summarizeGrowthRetained(profile, snapshot, now)
	if err != nil || b.Standard != (growthRetainedBytes{1, 2, 3}) || b.Archive != (growthRetainedBytes{4, 5, 6}) || b.TotalBytes != 21 || b.ObservationSHA256 == "" {
		t.Fatal(b, err)
	}
	for _, fault := range []string{"incomplete", "not required", "wrong target", "wrong location", "nearline", "coldline", "archive outside audit", "overflow", "duplicate", "bad size"} {
		t.Run(fault, func(t *testing.T) {
			s, p := snapshot, profile
			s.Objects = append([]retentionObject(nil), snapshot.Objects...)
			switch fault {
			case "incomplete":
				s.SoftDeletedComplete = false
			case "not required":
				p.Target.RequireSoftDeleted = false
			case "wrong target":
				s.Generation = "999"
			case "wrong location":
				p.Profile.Location = "europe-west1"
			case "nearline":
				s.Objects[0].StorageClass = "NEARLINE"
			case "coldline":
				s.Objects[0].StorageClass = "COLDLINE"
			case "archive outside audit":
				p.Profile.ResourceID = "control"
			case "overflow":
				s.Objects[0].Size = strconv.FormatInt(math.MaxInt64, 10)
			case "duplicate":
				s.Objects = append(s.Objects, s.Objects[0])
			case "bad size":
				s.Objects[0].Size = "01"
			}
			if _, err := summarizeGrowthRetained(p, s, now); err == nil {
				t.Fatal("unsupported or incomplete observation accepted")
			}
		})
	}
}

func TestDiskGrowthRetainedStorageBracketsAllBucketsAndEnforcesForecastFloors(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := source.plan.StorageProfiles(approvedAt(approval))
	if err != nil {
		t.Fatal(err)
	}
	var targets []growthRetainedTarget
	snapshots := map[string]retentionStorage{}
	workload := growthMonthlyWorkload{Storage: map[string]pricing.RegionalStandardStorageUsage{}, Backup: growthBackupUsage{StartingHomeBytes: 30, StartingDRBytes: 30}}
	lock, err := control.LockObjectName(approval.Scope().Environment)
	if err != nil {
		t.Fatal(err)
	}
	controlBucket, homeBucket := "", ""
	for _, p := range profiles {
		switch p.ResourceID {
		case "control":
			controlBucket = p.Name
		case "backup":
			homeBucket = p.Name
		}
	}
	for _, p := range profiles {
		target, s, _ := retentionStorageFixture()
		target.Account, target.Project, target.ProjectNumber, target.Bucket = source.inputs.Account, source.inputs.Project, source.number, p.Name
		target.CreatedAt, target.RequireSoftDeleted = source.completion.CompletedAt.Format(time.RFC3339Nano), true
		s.retentionStorageTarget = target
		s.BucketState.Name, s.BucketState.ProjectNumber, s.BucketState.CreatedAt, s.BucketState.Location = p.Name, source.number, target.CreatedAt, p.Location
		s.Objects[0].TimeCreated = source.completion.CompletedAt.Add(time.Minute).Format(time.RFC3339Nano)
		targets = append(targets, growthRetainedTarget{p, target})
		live := s.Objects[0]
		live.Name = "historical/live"
		old := live
		old.Name = "historical/old"
		old.TimeDeleted = now.Add(-time.Hour).Format(time.RFC3339Nano)
		soft := live
		soft.Name = "historical/soft"
		soft.SoftDeleteTime = now.Add(-time.Hour).Format(time.RFC3339Nano)
		soft.HardDeleteTime = now.Add(time.Hour).Format(time.RFC3339Nano)
		s.Objects = []retentionObject{live, old, soft}
		if p.ResourceID == "audit" {
			for _, object := range []retentionObject{live, old, soft} {
				object.Name = "zarchive/" + object.Name
				object.StorageClass = "ARCHIVE"
				s.Objects = append(s.Objects, object)
			}
			workload.Archive = pricing.RegionalArchiveUsage{Seconds: 86400, LiveBytes: 10, NoncurrentBytes: 10, SoftDeletedBytes: 10}
		}
		snapshots[p.Name] = s
		workload.Storage[p.ResourceID] = pricing.RegionalStandardStorageUsage{Seconds: 86400, LiveBytes: 10, NoncurrentBytes: 10, SoftDeletedBytes: 10}
	}
	run := func(t *testing.T, fault string) (diskGrowthRetained, error) {
		t.Helper()
		at := now
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		copySource := *source
		copySource.files = map[string][]byte{}
		for k, v := range source.files {
			copySource.files[k] = v
		}
		ts := append([]growthRetainedTarget(nil), targets...)
		if fault == "missing target" {
			ts = ts[:3]
		}
		if fault == "duplicate target" {
			ts[1] = ts[0]
		}
		if fault == "wrong account" {
			ts[0].Target.Account = "foreign@example.invalid"
		}
		if fault == "cancel before" {
			cancel()
		}
		reads, identities := 0, 0
		result, err := observeGrowthRetained(ctx, &copySource, ts, func() time.Time { return at }, time.Minute, growthRetainedReads{
			identity: func(context.Context) (string, error) {
				identities++
				if fault == "identity before" || (fault == "identity after" && identities == 2) {
					return "999", nil
				}
				return source.number, nil
			},
			storage: func(_ context.Context, target retentionStorageTarget) (retentionStorage, error) {
				reads++
				s := snapshots[target.Bucket]
				s.Objects = append([]retentionObject(nil), s.Objects...)
				if fault == "read error" {
					return retentionStorage{}, errors.New("synthetic read failure")
				}
				if fault == "partial" {
					s.SoftDeletedComplete = false
				}
				if fault == "replacement" {
					s.Generation = "999"
				}
				if fault == "object drift" && reads == 5 {
					s.Objects[0].Size = "11"
				}
				if fault == "bucket drift" && reads == 5 {
					s.BucketState.Metageneration = "2"
				}
				// The second inventory sees one more lock generation: the owner's
				// renewal (accepted), a foreign lock-named object, or the lock
				// name in a bucket other than control (both refused).
				// Live attempt 169: a fifteen-minute PITR chunk landed in the home
				// bucket between its two inventories (accepted); an object outside
				// pbmPitr/ or a changed earlier object is still refused.
				if reads > 4 && target.Bucket == homeBucket && (fault == "new PITR chunk" || fault == "new non-PITR object" || fault == "deleted PITR chunk") {
					chunk := s.Objects[0]
					chunk.Name, chunk.Size = "r1/pbmPitr/rs0/20261218/20261218170536-1.20261218172036-1.oplog.s2", "5"
					switch fault {
					case "new non-PITR object":
						chunk.Name = "r1/other/object"
					case "deleted PITR chunk":
						chunk.TimeDeleted = now.Format(time.RFC3339Nano)
					}
					s.Objects = append(s.Objects, chunk)
					return s, nil
				}
				if reads > 4 {
					renewal := s.Objects[0]
					renewal.Name, renewal.Size = lock.String(), "7"
					switch {
					case fault == "own lock renewed" && target.Bucket == controlBucket:
					case fault == "foreign lock drift" && target.Bucket == controlBucket:
						renewal.Name = "locks/other.json"
					case fault == "lock outside control" && target.Bucket != controlBucket:
					default:
						return s, nil
					}
					s.Objects = append(s.Objects, renewal)
				}
				if fault == "expire" {
					at = now.Add(time.Minute)
				}
				if fault == "clock reversal" {
					at = now.Add(-time.Nanosecond)
				}
				if fault == "cancel during" {
					cancel()
				}
				if fault == "source changed" {
					delete(copySource.files, "deployment-approval-"+approval.Scope().OperationID+".json")
				}
				return s, nil
			},
		})
		if fault == "none" && (reads != 8 || identities != 2) {
			t.Fatal("not all inventories bracketed", reads, identities)
		}
		return result, err
	}
	for _, fault := range []string{"none", "missing target", "duplicate target", "wrong account", "cancel before", "identity before", "identity after", "read error", "partial", "replacement", "object drift", "bucket drift", "expire", "clock reversal", "cancel during", "source changed", "own lock renewed", "foreign lock drift", "lock outside control", "new PITR chunk", "new non-PITR object", "deleted PITR chunk"} {
		t.Run(fault, func(t *testing.T) {
			result, err := run(t, fault)
			if fault == "new PITR chunk" {
				base, baseErr := run(t, "none")
				if err != nil || baseErr != nil || len(result.buckets) != 4 {
					t.Fatal("PITR chunk written between inventories refused", err, baseErr)
				}
				for i, b := range result.buckets {
					want := base.buckets[i].Standard.Live
					if b.Profile.ResourceID == "backup" {
						want += 5
					}
					if b.Standard.Live != want {
						t.Fatal("new PITR chunk not counted from the later inventory", b.Profile.ResourceID, b.Standard.Live, want)
					}
				}
				return
			}
			if fault == "own lock renewed" {
				base, baseErr := run(t, "none")
				if err != nil || baseErr != nil || len(result.buckets) != 4 {
					t.Fatal("owner lock renewal between inventories refused", err, baseErr)
				}
				for i, b := range result.buckets {
					want := base.buckets[i].Standard.Live
					if b.Profile.ResourceID == "control" {
						want += 7
					}
					if b.Standard.Live != want {
						t.Fatal("renewed lock generation not counted from the later inventory", b.Profile.ResourceID, b.Standard.Live, want)
					}
				}
				return
			}
			if fault != "none" {
				if err == nil {
					t.Fatal("unusable inventory accepted")
				}
				return
			}
			if err != nil || !result.coveredBy(source, workload, now) {
				t.Fatal("valid inventory floors", err)
			}
			if result.coveredBy(source, workload, now.Add(time.Minute)) || result.coveredBy(source, workload, now.Add(-time.Nanosecond)) {
				t.Fatal("stale inventory accepted")
			}
			raw := result.JSON()
			raw[0] ^= 1
			if result.JSON()[0] != '{' {
				t.Fatal("receipt alias")
			}
			for kind, u := range workload.Storage {
				u.LiveBytes--
				workload.Storage[kind] = u
				if result.coveredBy(source, workload, now) {
					t.Fatal("underestimated retained bytes", kind)
				}
				u.LiveBytes++
				workload.Storage[kind] = u
			}
			for _, state := range []string{"noncurrent", "soft-deleted"} {
				for kind, usage := range workload.Storage {
					changed := usage
					if state == "noncurrent" {
						changed.NoncurrentBytes--
					} else {
						changed.SoftDeletedBytes--
					}
					workload.Storage[kind] = changed
					if result.coveredBy(source, workload, now) {
						t.Fatal("state floor omitted", kind, state)
					}
					workload.Storage[kind] = usage
				}
			}
			archive := workload.Archive
			for _, state := range []string{"live", "noncurrent", "soft-deleted"} {
				changed := archive
				switch state {
				case "live":
					changed.LiveBytes--
				case "noncurrent":
					changed.NoncurrentBytes--
				default:
					changed.SoftDeletedBytes--
				}
				workload.Archive = changed
				if result.coveredBy(source, workload, now) {
					t.Fatal("archive floor omitted", state)
				}
			}
			workload.Archive = archive
			workload.Backup.StartingHomeBytes--
			if result.coveredBy(source, workload, now) {
				t.Fatal("home starting bytes omitted retained generations")
			}
			workload.Backup.StartingHomeBytes++
			workload.Backup.StartingDRBytes--
			if result.coveredBy(source, workload, now) {
				t.Fatal("DR starting bytes omitted retained generations")
			}
			workload.Backup.StartingDRBytes++
		})
	}
	if _, err := growthRetainedTargets(source); err == nil {
		t.Fatal("missing original initial-bucket creation accepted")
	}
}
