// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func inventoryTestTarget() retentionStorageTarget {
	return retentionStorageTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789", Bucket: "home-bucket", Generation: "1700000000000001", CreatedAt: "2026-11-01T00:00:00Z"}
}

const growthTestBucket = `{"name":"home-bucket","projectNumber":"123456789","generation":"1700000000000001","metageneration":"3","timeCreated":"2026-11-01T00:00:00Z"}`

func TestGoogleGrowthStorageListsLivePrefixBetweenBucketReads(t *testing.T) {
	target := growthStorageTarget{retentionStorageTarget: inventoryTestTarget(), Prefix: "backups/"}
	item := func(name, gen string) string {
		return `{"bucket":"home-bucket","name":"` + name + `","size":"7","crc32c":"AAAAAA==","generation":"` + gen + `","timeCreated":"2026-11-29T09:00:00Z"}`
	}
	reader, requests, _ := drTransferReaderFixture(t, []drReply{
		{200, growthTestBucket},
		{200, `{"items":[` + item("backups/b", "2") + `],"nextPageToken":"p"}`},
		{200, `{"items":[` + item("backups/a", "1") + `]}`},
		{200, growthTestBucket},
	})
	raw, err := reader.growthStorage(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseGrowthStorage(raw, target, time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC))
	if err != nil || len(got.Objects) != 2 || got.Objects[0].Name != "backups/a" || got.BucketState.Metageneration != "3" {
		t.Fatalf("%s %v", raw, err)
	}
	list := (*requests)[1].URL.Query()
	if (*requests)[0].URL.Query().Get("fields") != growthBucketFields || list.Get("fields") != growthObjectFields || list.Get("prefix") != "backups/" || list.Get("versions") != "false" || list.Get("softDeleted") != "false" || list.Get("maxResults") != "1000" || (*requests)[2].URL.Query().Get("pageToken") != "p" {
		t.Fatal("growth requests changed", (*requests)[1].URL)
	}
	for name, replies := range map[string][]drReply{
		"bucket changed":  {{200, growthTestBucket}, {200, `{}`}, {200, strings.Replace(growthTestBucket, `"3"`, `"4"`, 1)}},
		"older object":    {{200, growthTestBucket}, {200, `{"items":[` + strings.Replace(item("backups/a", "1"), "2026-11-29", "2026-10-29", 1) + `]}`}},
		"bad checksum":    {{200, growthTestBucket}, {200, `{"items":[` + strings.Replace(item("backups/a", "1"), "AAAAAA==", "AAAA", 1) + `]}`}},
		"outside prefix":  {{200, growthTestBucket}, {200, `{"items":[` + item("other/a", "1") + `]}`}},
		"extra field":     {{200, growthTestBucket}, {200, `{"items":[` + strings.Replace(item("backups/a", "1"), `"bucket"`, `"md5Hash":"x","bucket"`, 1) + `]}`}},
		"duplicate key":   {{200, `{"name":"home-bucket","name":"home-bucket","projectNumber":"123456789","generation":"1700000000000001","metageneration":"3","timeCreated":"2026-11-01T00:00:00Z"}`}},
		"foreign project": {{200, strings.Replace(growthTestBucket, "123456789", "987654321", 1)}},
	} {
		t.Run(name, func(t *testing.T) {
			reader, _, _ := drTransferReaderFixture(t, replies)
			if raw, err := reader.growthStorage(context.Background(), target); err == nil {
				t.Fatalf("accepted %s", raw)
			}
		})
	}
}

func TestGoogleRetentionStorageInventoriesEveryGeneration(t *testing.T) {
	target := inventoryTestTarget()
	bucket := `{"kind":"storage#bucket","name":"home-bucket","projectNumber":"123456789","generation":"1700000000000001","metageneration":"3","timeCreated":"2026-11-01T00:00:00Z","location":"US-CENTRAL1","storageClass":"STANDARD","versioning":{"enabled":true},"softDeletePolicy":{"retentionDurationSeconds":"604800","effectiveTime":"2026-11-01T00:00:00Z"}}`
	live := `{"bucket":"home-bucket","name":"backups/a","size":"5","crc32c":"AAAAAA==","generation":"2","metageneration":"1","timeCreated":"2026-11-29T09:00:00Z","storageClass":"STANDARD"}`
	noncurrent := `{"bucket":"home-bucket","name":"backups/a","size":"4","crc32c":"AAAAAA==","generation":"1","metageneration":"1","timeCreated":"2026-11-28T09:00:00Z","timeDeleted":"2026-11-29T09:00:00Z","storageClass":"STANDARD","temporaryHold":false}`
	softDeleted := `{"bucket":"home-bucket","name":"backups/z","size":"1","crc32c":"AAAAAA==","generation":"9","metageneration":"1","timeCreated":"2026-11-20T09:00:00Z","timeDeleted":"2026-11-21T09:00:00Z","softDeleteTime":"2026-11-21T09:00:00Z","hardDeleteTime":"2026-11-28T09:00:00Z","storageClass":"STANDARD"}`
	reader, requests, _ := drTransferReaderFixture(t, []drReply{
		{200, bucket},
		{200, `{"kind":"storage#objects","items":[` + live + `,` + noncurrent + `]}`},
		{200, `{"kind":"storage#objects","items":[` + softDeleted + `]}`},
		{200, bucket},
	})
	raw, err := reader.retentionStorage(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseRetentionStorage(raw, target, time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC))
	if err != nil || len(got.Objects) != 3 || got.Objects[0].Generation != "1" || got.Objects[1].Generation != "2" || !got.SoftDeletedComplete || got.BucketState.Location != "us-central1" || !got.BucketState.Versioning || got.BucketState.SoftDeleteSeconds != "604800" {
		t.Fatalf("%s %v", raw, err)
	}
	first, second := (*requests)[1].URL.Query(), (*requests)[2].URL.Query()
	if first.Get("versions") != "true" || first.Get("softDeleted") != "false" || second.Get("versions") != "false" || second.Get("softDeleted") != "true" || first.Has("prefix") || first.Has("fields") {
		t.Fatal("retention listings changed", (*requests)[1].URL, (*requests)[2].URL)
	}
	// Without soft deletion (and without the requirement) only one listing runs.
	disabled := strings.Replace(bucket, `"604800"`, `"0"`, 1)
	reader, requests, _ = drTransferReaderFixture(t, []drReply{{200, disabled}, {200, `{"items":[` + live + `]}`}, {200, disabled}})
	if raw, err := reader.retentionStorage(context.Background(), target); err != nil || !strings.Contains(string(raw), `"softDeletedComplete":false`) || len(*requests) != 3 {
		t.Fatalf("%s %v", raw, err)
	}
	for name, replies := range map[string][]drReply{
		"autoclass":         {{200, strings.Replace(bucket, `"storageClass":"STANDARD"`, `"storageClass":"STANDARD","autoclass":{"enabled":true}`, 1)}},
		"unknown soft key":  {{200, strings.Replace(bucket, `"effectiveTime"`, `"other":"x","effectiveTime"`, 1)}},
		"inconsistent soft": {{200, bucket}, {200, `{"items":[` + softDeleted + `]}`}},
		"duplicate":         {{200, bucket}, {200, `{"items":[` + live + `,` + live + `]}`}},
		"bucket changed":    {{200, bucket}, {200, `{}`}, {200, `{}`}, {200, strings.Replace(bucket, `"3"`, `"4"`, 1)}},
	} {
		t.Run(name, func(t *testing.T) {
			reader, _, _ := drTransferReaderFixture(t, replies)
			if raw, err := reader.retentionStorage(context.Background(), target); err == nil {
				t.Fatalf("accepted %s", raw)
			}
		})
	}
}

// Live attempt 156: the audit bucket is created with soft delete disabled and
// the listing API refuses soft-deleted listings for it. Required coverage is
// complete and empty only while its metadata never changed (metageneration 1).
func TestGoogleRetentionStorageRequiredSoftCoverageOfNeverEnabledBucket(t *testing.T) {
	target := inventoryTestTarget()
	target.RequireSoftDeleted = true
	bucket := `{"kind":"storage#bucket","name":"home-bucket","projectNumber":"123456789","generation":"1700000000000001","metageneration":"1","timeCreated":"2026-11-01T00:00:00Z","location":"US-CENTRAL1","storageClass":"STANDARD","versioning":{"enabled":true},"softDeletePolicy":{"retentionDurationSeconds":"0","effectiveTime":"2026-11-01T00:00:00Z"}}`
	live := `{"bucket":"home-bucket","name":"backups/a","size":"5","crc32c":"AAAAAA==","generation":"2","metageneration":"1","timeCreated":"2026-11-29T09:00:00Z","storageClass":"STANDARD"}`
	reader, requests, _ := drTransferReaderFixture(t, []drReply{{200, bucket}, {200, `{"items":[` + live + `]}`}, {200, bucket}})
	raw, err := reader.retentionStorage(context.Background(), target)
	if err != nil || !strings.Contains(string(raw), `"softDeletedComplete":true`) || len(*requests) != 3 {
		t.Fatalf("%s %v", raw, err)
	}
	if got, err := parseRetentionStorage(raw, target, time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)); err != nil || len(got.Objects) != 1 {
		t.Fatal("never-enabled coverage unusable", err)
	}
	// Changed metadata may have enabled soft delete earlier: the refused listing
	// leaves the coverage incomplete.
	changed := strings.Replace(bucket, `"metageneration":"1"`, `"metageneration":"2"`, 1)
	reader, _, _ = drTransferReaderFixture(t, []drReply{{200, changed}, {200, `{"items":[` + live + `]}`}, {400, `{"error":{"code":400}}`}})
	if raw, err := reader.retentionStorage(context.Background(), target); err == nil {
		t.Fatalf("changed bucket accepted %s", raw)
	}
}
