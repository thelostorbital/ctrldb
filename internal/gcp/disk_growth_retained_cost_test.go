// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

// Synthetic inventories use the production two-pass observer. They do not
// represent live-provider observations or original creation provenance.
func growthCostRetainedFixture(t *testing.T, source *diskGrowthSource, now time.Time, ttl time.Duration) diskGrowthRetained {
	t.Helper()
	profiles, err := source.plan.StorageProfiles(approvedAt(source.approval))
	if err != nil {
		t.Fatal(err)
	}
	var targets []growthRetainedTarget
	snapshots := map[string]retentionStorage{}
	for _, p := range profiles {
		target, s, _ := retentionStorageFixture()
		target.Account, target.Project, target.ProjectNumber, target.Bucket = source.inputs.Account, source.inputs.Project, source.number, p.Name
		target.CreatedAt, target.RequireSoftDeleted = source.completion.CompletedAt.Format(time.RFC3339Nano), true
		s.retentionStorageTarget = target
		s.BucketState.Name, s.BucketState.ProjectNumber, s.BucketState.CreatedAt, s.BucketState.Location = p.Name, source.number, target.CreatedAt, p.Location
		template := s.Objects[0]
		s.Objects = []retentionObject{}
		n := int64(0)
		if p.ResourceID == "backup" {
			n = 5
		}
		if p.ResourceID == "dr-backup" {
			n = 10
		}
		if n > 0 {
			old := template
			old.Name, old.Size, old.TimeCreated = "historical/noncurrent", strconv.FormatInt(n, 10), source.completion.CompletedAt.Add(time.Minute).Format(time.RFC3339Nano)
			old.TimeDeleted = now.Add(-time.Hour).Format(time.RFC3339Nano)
			soft := old
			soft.Name, soft.TimeDeleted, soft.SoftDeleteTime, soft.HardDeleteTime = "historical/soft", "", now.Add(-time.Hour).Format(time.RFC3339Nano), now.Add(time.Hour).Format(time.RFC3339Nano)
			s.Objects = []retentionObject{old, soft}
		}
		targets = append(targets, growthRetainedTarget{p, target})
		snapshots[p.Name] = s
	}
	v, err := observeGrowthRetained(context.Background(), source, targets, func() time.Time { return now }, ttl, growthRetainedReads{
		identity: func(context.Context) (string, error) { return source.number, nil },
		storage: func(_ context.Context, target retentionStorageTarget) (retentionStorage, error) {
			return snapshots[target.Bucket], nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func bindGrowthCostFixture(t *testing.T, source *diskGrowthSource, monthly diskGrowthMonthlyCost, now time.Time, ttl time.Duration) diskGrowthMonthlyCost {
	t.Helper()
	result, err := bindDiskGrowthRetainedCost(source, monthly, growthCostRetainedFixture(t, source, now, ttl), now)
	if err != nil {
		t.Fatal(err)
	}
	result, err = bindDiskGrowthSecretCost(source, result, growthCostSecretsFixture(t, source, now, ttl), now)
	if err != nil {
		t.Fatal(err)
	}
	result, err = bindDiskGrowthNATCost(source, result, growthCostNATFixture(t, source, now, ttl), now)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestDiskGrowthCostReviewRequiresBoundRetainedCoverage(t *testing.T) {
	source, u, month, now := growthMonthlyWorkloadFixture(t)
	shape, catalogs := growthMonthlyCatalogFixture(t, source, u, month, now)
	old, next := source.data.SizeGiB, source.data.SizeGiB+25
	monthly, err := priceDiskGrowthMonthly(source, shape, u, catalogs, old, next, month, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepareDiskGrowthCostReview(source, monthly, old, next, now); err == nil {
		t.Fatal("unobserved estimate accepted as review")
	}
	retained := growthCostRetainedFixture(t, source, now, 20*time.Second)
	bound, err := bindDiskGrowthRetainedCost(source, monthly, retained, now)
	if err != nil {
		t.Fatal(err)
	}
	bound, err = bindDiskGrowthSecretCost(source, bound, growthCostSecretsFixture(t, source, now, time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	bound, err = bindDiskGrowthNATCost(source, bound, growthCostNATFixture(t, source, now, time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	review, err := prepareDiskGrowthCostReview(source, bound, old, next, now)
	if err != nil || review.cost.ValidUntil != retained.validUntil || bound.totalMicros != monthly.totalMicros || bound.observedAt != monthly.observedAt {
		t.Fatal("retained binding or lifetime", err)
	}
	if _, err := bindDiskGrowthRetainedCost(source, bound, retained, now); err == nil {
		t.Fatal("rebinding renewed evidence")
	}
	for _, fault := range []string{"zero inventory", "source digest", "expired inventory", "future inventory", "state undercoverage", "starting undercoverage", "receipt bytes", "private inventory omitted", "inventory receipt replaced", "renewed inventory lifetime", "changed priced workload"} {
		t.Run(fault, func(t *testing.T) {
			r, m, at := retained, monthly, now
			r.buckets = append([]growthRetainedBucket(nil), retained.buckets...)
			switch fault {
			case "zero inventory":
				r = diskGrowthRetained{}
			case "source digest":
				r.sourceSHA = ""
			case "expired inventory":
				at = retained.validUntil
			case "future inventory":
				r.observedAt = now.Add(time.Second)
			case "state undercoverage":
				for i := range r.buckets {
					if r.buckets[i].Profile.ResourceID == "backup" {
						r.buckets[i].Standard.Noncurrent++
					}
				}
			case "starting undercoverage":
				for i := range r.buckets {
					if r.buckets[i].Profile.ResourceID == "backup" {
						r.buckets[i].TotalBytes++
					}
				}
			case "receipt bytes":
				m.document = []byte(`{}`)
			case "private inventory omitted":
				m = bound
				m.retained = nil
			case "inventory receipt replaced":
				m = bound
				var wire diskGrowthMonthlyWire
				if json.Unmarshal(m.document, &wire) != nil {
					t.Fatal("wire fixture")
				}
				wire.RetainedStorage = json.RawMessage(`{}`)
				m.document, _ = json.Marshal(wire)
				m.documentSHA = backupHash(m.document)
			case "renewed inventory lifetime":
				m = bound
				m.validUntil = retained.validUntil.Add(time.Second)
			case "changed priced workload":
				m = bound
				var wire diskGrowthMonthlyWire
				var workload map[string]json.RawMessage
				if json.Unmarshal(m.document, &wire) != nil || json.Unmarshal(wire.Workload, &workload) != nil {
					t.Fatal("workload fixture")
				}
				workload["Workload"] = json.RawMessage(`{}`)
				wire.Workload, _ = json.Marshal(workload)
				m.document, _ = json.Marshal(wire)
				m.documentSHA = backupHash(m.document)
			}
			if fault == "private inventory omitted" || fault == "inventory receipt replaced" || fault == "renewed inventory lifetime" || fault == "changed priced workload" {
				if _, err := prepareDiskGrowthCostReview(source, m, old, next, at); err == nil {
					t.Fatal("invalid inventory binding admitted")
				}
			} else if _, err := bindDiskGrowthRetainedCost(source, m, r, at); err == nil {
				t.Fatal("invalid inventory bound")
			}
		})
	}
	before := bound.JSON()
	retained.document[0] = '!'
	retained.buckets[0].TotalBytes++
	if !bytes.Equal(before, bound.JSON()) || !growthMonthlyRetainedCovered(source, bound, now) {
		t.Fatal("binding retained input aliases")
	}
}
