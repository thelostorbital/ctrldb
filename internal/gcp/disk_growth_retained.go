// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type growthRetainedTarget struct {
	Profile provision.BucketStorageProfile
	Target  retentionStorageTarget
}

// Resolve every original incarnation before hashing source evidence for costs.
func growthRetainedTargets(source *diskGrowthSource) ([]growthRetainedTarget, error) {
	if source == nil || !source.unchanged() {
		return nil, errDiskGrowthSource
	}
	profiles, err := source.plan.StorageProfiles(approvedAt(source.approval))
	if err != nil || len(profiles) != 4 {
		return nil, errDiskGrowthSource
	}
	seen := map[string]bool{}
	var targets []growthRetainedTarget
	for _, p := range profiles {
		var b control.BucketDescriptor
		switch p.ResourceID {
		case "control", "audit":
			b, err = source.originalInitialBucket(p.ResourceID)
		case "backup", "dr-backup":
			b, err = source.originalBackupBucket(p.ResourceID)
		default:
			return nil, errDiskGrowthSource
		}
		if err != nil || seen[p.ResourceID] || b.Identity.Name != p.Name || b.Identity.Project != p.Project || b.Identity.Location != p.Location {
			return nil, errDiskGrowthSource
		}
		seen[p.ResourceID] = true
		target := retentionStorageTarget{Account: source.inputs.Account, Project: p.Project, ProjectNumber: source.number, Bucket: p.Name, Generation: strconv.FormatInt(b.Generation, 10), CreatedAt: b.TimeCreated.Format(time.RFC3339Nano), RequireSoftDeleted: true}
		if !target.valid() {
			return nil, errDiskGrowthSource
		}
		targets = append(targets, growthRetainedTarget{p, target})
	}
	if !source.unchanged() {
		return nil, errDiskGrowthSource
	}
	return targets, nil
}

type growthRetainedBytes struct{ Live, Noncurrent, SoftDeleted int64 }

func (b growthRetainedBytes) covered(live, old, soft int64) bool {
	return live >= b.Live && old >= b.Noncurrent && soft >= b.SoftDeleted
}

type growthRetainedBucket struct {
	Profile           provision.BucketStorageProfile
	Target            retentionStorageTarget
	Standard, Archive growthRetainedBytes
	TotalBytes        int64
	ObservationSHA256 string
}

// Re-parse the complete snapshot even for an in-process reader. Count all
// prefixes and generations, including held data; grant no deletion credit.
func summarizeGrowthRetained(target growthRetainedTarget, snapshot retentionStorage, now time.Time) (growthRetainedBucket, error) {
	fail := func() (growthRetainedBucket, error) { return growthRetainedBucket{}, errRetention }
	raw, err := json.Marshal(snapshot)
	if err != nil || !target.Target.RequireSoftDeleted {
		return fail()
	}
	s, err := parseRetentionStorage(raw, target.Target, now)
	if err != nil || !s.SoftDeletedComplete || s.BucketState.Location != target.Profile.Location || target.Profile.Name != target.Target.Bucket || target.Profile.Project != target.Target.Project {
		return fail()
	}
	b := growthRetainedBucket{Profile: target.Profile, Target: target.Target, ObservationSHA256: backupHash(raw)}
	for _, o := range s.Objects {
		n, err := strconv.ParseInt(o.Size, 10, 64)
		if err != nil || n < 0 || b.TotalBytes > math.MaxInt64-n {
			return fail()
		}
		b.TotalBytes += n
		var state *growthRetainedBytes
		switch o.StorageClass {
		case "STANDARD":
			state = &b.Standard
		case "ARCHIVE":
			if target.Profile.ResourceID != "audit" {
				return fail()
			}
			state = &b.Archive
		default:
			return fail()
		}
		switch {
		case o.SoftDeleteTime != "":
			state.SoftDeleted += n
		case o.TimeDeleted != "":
			state.Noncurrent += n
		default:
			state.Live += n
		}
	}
	return b, nil
}

type diskGrowthRetained struct {
	sourceSHA              string
	buckets                []growthRetainedBucket
	observedAt, validUntil time.Time
	document               []byte
}

func (v diskGrowthRetained) JSON() []byte { return bytes.Clone(v.document) }

type growthRetainedReads struct {
	identity func(context.Context) (string, error)
	storage  func(context.Context, retentionStorageTarget) (retentionStorage, error)
}

// sameRetainedStorage requires two inventories of one bucket to be identical,
// except that the control bucket's environment lock may gain generations: the
// held owner renews that one object while it keeps ownership, so a renewal
// between the two reads is expected. Every other object, generation and the
// bucket itself must still match exactly.
//
// The home and DR backup buckets may likewise gain new live PITR chunks: the
// running database uploads one every fifteen minutes, and live attempt 169
// saw one land between the two reads of the home bucket. Only a new object
// name under a pbmPitr/ path qualifies; every earlier object must be unchanged.
func sameRetainedStorage(before, after retentionStorage, resourceID, lock string) bool {
	switch resourceID {
	case "control":
		withoutLock := func(s retentionStorage) retentionStorage {
			s.Objects = slices.DeleteFunc(slices.Clone(s.Objects), func(o retentionObject) bool { return o.Name == lock })
			return s
		}
		return sameRetentionStorage(withoutLock(before), withoutLock(after))
	case "backup", "dr-backup":
		earlier := map[string]bool{}
		for _, o := range before.Objects {
			earlier[o.Name] = true
		}
		after.Objects = slices.DeleteFunc(slices.Clone(after.Objects), func(o retentionObject) bool {
			return !earlier[o.Name] && o.live() && strings.Contains(o.Name, "/pbmPitr/") && !strings.HasPrefix(o.Name, "/")
		})
		return sameRetentionStorage(before, after)
	}
	return sameRetentionStorage(before, after)
}

func observeGrowthRetained(ctx context.Context, source *diskGrowthSource, targets []growthRetainedTarget, clock func() time.Time, ttl time.Duration, read growthRetainedReads) (diskGrowthRetained, error) {
	fail := func() (diskGrowthRetained, error) { return diskGrowthRetained{}, errRetention }
	if ctx == nil || ctx.Err() != nil || source == nil || !source.unchanged() || len(targets) != 4 || clock == nil || ttl <= 0 || read.identity == nil || read.storage == nil {
		return fail()
	}
	started := clock().UTC()
	if !iamValidUTC(started) || started.Before(source.completion.CompletedAt) {
		return fail()
	}
	until, last := started.Add(ttl), started
	files, err := source.recordsJSON()
	if err != nil {
		return fail()
	}
	digest := backupHash(files)
	current := func() bool {
		now := clock().UTC()
		files, err := source.recordsJSON()
		ok := err == nil && ctx.Err() == nil && !now.Before(last) && now.Before(until) && source.unchanged() && backupHash(files) == digest
		last = now
		return ok
	}
	ctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	number, err := read.identity(ctx)
	if err != nil || number != source.number || !current() {
		return fail()
	}
	seen := map[string]bool{}
	snapshots := make([]retentionStorage, len(targets))
	v := diskGrowthRetained{sourceSHA: digest, observedAt: started, validUntil: until}
	for i, target := range targets {
		p, t := target.Profile, target.Target
		expected, profileErr := plannedStorageProfile(source.plan, p.ResourceID, approvedAt(source.approval))
		if profileErr != nil || expected != p {
			return fail()
		}
		if (p.ResourceID != "control" && p.ResourceID != "audit" && p.ResourceID != "backup" && p.ResourceID != "dr-backup") || seen[p.ResourceID] || t.Account != source.inputs.Account || t.Project != source.inputs.Project || t.ProjectNumber != source.number || !t.RequireSoftDeleted {
			return fail()
		}
		seen[p.ResourceID] = true
		snapshots[i], err = read.storage(ctx, t)
		if err != nil || !current() {
			return fail()
		}
		b, err := summarizeGrowthRetained(target, snapshots[i], last)
		if err != nil {
			return fail()
		}
		v.buckets = append(v.buckets, b)
	}
	lock, err := control.LockObjectName(source.approval.Scope().Environment)
	if err != nil {
		return fail()
	}
	for i, target := range targets {
		after, err := read.storage(ctx, target.Target)
		if err != nil || !current() || !sameRetainedStorage(snapshots[i], after, target.Profile.ResourceID, lock.String()) {
			return fail()
		}
		// The later inventory is the one priced, so lock generations written
		// between the two reads are counted, never credited.
		b, err := summarizeGrowthRetained(target, after, last)
		if err != nil {
			return fail()
		}
		v.buckets[i] = b
	}
	number, err = read.identity(ctx)
	if err != nil || number != source.number || !current() {
		return fail()
	}
	v.document, err = json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ProjectNumber string
		Buckets                                               []growthRetainedBucket
		ObservedAt, ValidUntil                                time.Time
	}{"DiskGrowthRetainedStorageV1", digest, source.approval.Scope().OperationID, source.number, v.buckets, started, until})
	if err != nil || !current() {
		return fail()
	}
	return v, nil
}

func (c *ReadClient) readDiskGrowthRetained(ctx context.Context, source *diskGrowthSource) (diskGrowthRetained, error) {
	if c == nil || c.boundary == nil || c.clock == nil || source == nil {
		return diskGrowthRetained{}, errRetention
	}
	targets, err := growthRetainedTargets(source)
	if err != nil {
		return diskGrowthRetained{}, err
	}
	return observeGrowthRetained(ctx, source, targets, c.clock, c.evidenceTTL, growthRetainedReads{
		identity: func(ctx context.Context) (string, error) {
			identity, err := c.readSDKIdentity(ctx, commandContext{account: source.inputs.Account, project: source.inputs.Project})
			return identity.projectNumber, err
		},
		storage: func(ctx context.Context, t retentionStorageTarget) (retentionStorage, error) {
			return c.readRetentionStorage(ctx, t)
		},
	})
}

// Capacity floors preserve each observed billed state for the entire forecast
// interval. Starting backup totals also include every retained generation;
// the existing workload consistency check adds all forecast new backup bytes.
func (v diskGrowthRetained) coveredBy(source *diskGrowthSource, u growthMonthlyWorkload, now time.Time) bool {
	if source == nil || !source.unchanged() || !iamValidUTC(now) || now.Before(v.observedAt) || !now.Before(v.validUntil) || len(v.document) == 0 || len(v.buckets) != 4 || len(u.Storage) != 4 {
		return false
	}
	raw, err := source.recordsJSON()
	if err != nil || backupHash(raw) != v.sourceSHA {
		return false
	}
	seen := map[string]bool{}
	for _, b := range v.buckets {
		kind := b.Profile.ResourceID
		s, ok := u.Storage[kind]
		if !ok || seen[kind] || !b.Standard.covered(s.LiveBytes, s.NoncurrentBytes, s.SoftDeletedBytes) {
			return false
		}
		seen[kind] = true
		switch kind {
		case "backup":
			if u.Backup.StartingHomeBytes < b.TotalBytes {
				return false
			}
		case "dr-backup":
			if u.Backup.StartingDRBytes < b.TotalBytes {
				return false
			}
		case "audit":
			if !b.Archive.covered(u.Archive.LiveBytes, u.Archive.NoncurrentBytes, u.Archive.SoftDeletedBytes) {
				return false
			}
		case "control":
		default:
			return false
		}
	}
	return true
}
