// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/retention"
)

var errGrowthAvailability = errors.New("disk growth requires the rehearsed backup files and uninterrupted PITR coverage in the original protected bucket")

type growthRecoveryRoute struct {
	Bucket         growthStorageBucket
	Files          []RestoreObject
	MetadataSHA256 string
	Base           hostmongo.Timestamp
	Point          uint32
}

// This read-only evidence establishes a currently available rehearsed route.
// It does not prove current IAM/deny protection or authorize disk mutation.
type diskGrowthAvailability struct {
	RecoverySHA256, SourceSHA256 string
	Route                        growthRecoveryRoute
	ObservedAt, ValidUntil       time.Time
}

func (r *diskGrowthRecovery) storageTarget(source *diskGrowthSource) growthStorageTarget {
	return growthStorageTarget{retentionStorageTarget: retentionStorageTarget{Account: r.review.Account, Project: r.bucket.Identity.Project, ProjectNumber: source.number, Bucket: r.bucket.Identity.Name, Generation: strconv.FormatInt(r.bucket.Generation, 10), CreatedAt: r.bucket.TimeCreated.Format(time.RFC3339Nano)}, Prefix: strings.TrimSuffix(r.review.Source.Prefix, "/") + "/"}
}

func growthOriginalObjectMatches(original, current RestoreObject) bool {
	return !current.TimeCreated.IsZero() && original == current
}

// The live-prefix reader establishes live state. Only identity/content fields
// enter the shared metadata and PITR parsers; their hold results are not used.
func growthMetadataObject(o RestoreObject) retentionObject {
	return retentionObject{Name: o.Name, Generation: o.Generation, Size: o.Size, CRC32C: o.CRC32C, TimeCreated: o.TimeCreated.Format(time.RFC3339Nano)}
}

// Select only the reviewed backup subtree and a continuous set of rehearsed
// chunks. Retention of unrelated old backups is not a prerequisite.
func selectGrowthRecoveryRoute(r *diskGrowthRecovery, snapshot growthStorageSnapshot, metadata []byte, now time.Time) (growthRecoveryRoute, error) {
	fail := func() (growthRecoveryRoute, error) { return growthRecoveryRoute{}, errGrowthAvailability }
	if r == nil || r.replica == "" || r.base.Seconds == 0 || r.point <= r.base.Seconds || !iamValidUTC(now) || snapshot.Bucket != r.bucket.Identity.Name || snapshot.Generation != strconv.FormatInt(r.bucket.Generation, 10) {
		return fail()
	}
	live := map[string]RestoreObject{}
	originals := map[string]RestoreObject{}
	for _, o := range r.originalObjects {
		originals[o.Name] = o
	}
	for _, o := range snapshot.Objects {
		if _, duplicate := live[o.Name]; duplicate {
			return fail()
		}
		live[o.Name] = o
	}
	prefix := strings.TrimSuffix(r.review.Source.Prefix, "/")
	dataPrefix := prefix + "/" + r.review.Backup.Name + "/"
	chunkPrefix := prefix + "/pbmPitr/" + r.replica + "/"
	route := growthRecoveryRoute{Bucket: snapshot.BucketState, MetadataSHA256: backupHash(metadata), Base: r.base, Point: r.point}
	var chunks []retention.Chunk
	dataFiles, foundMetadata := 0, false
	for _, original := range r.originalObjects {
		current, exists := live[original.Name]
		matches := exists && growthOriginalObjectMatches(original, current)
		switch {
		case original.Name == r.review.Backup.MetadataObject:
			if !matches || original.Generation != r.review.Backup.MetadataGeneration {
				return fail()
			}
			backup, err := parseRetentionMetadata(metadata, growthMetadataObject(current), r.bucket.Identity.Name, prefix, r.replica, r.review.Source.Member, now)
			if err != nil || backup.Name != r.review.Backup.Name || backup.RestoreTime.Unix() != int64(r.base.Seconds) || backup.RestoreIncrement != r.base.Increment {
				return fail()
			}
			// PBM 2.15 reads DumpName and the OplogName directory from this
			// metadata. Keep both inside the fully retained backup subtree.
			// See pbm/backup/logical.go and restore/logical.go at v2.15.0.
			var m retentionPBMMetadata
			if json.Unmarshal(metadata, &m) != nil {
				return fail()
			}
			member := m.Replsets[0]
			root := r.review.Backup.Name + "/" + r.replica + "/"
			for _, name := range []string{member.BackupName, member.OplogName} {
				if !strings.HasPrefix(name, root) || len(name) <= len(root) || path.Clean(name) != name {
					return fail()
				}
			}
			dump := prefix + "/" + member.BackupName
			if !growthOriginalObjectMatches(originals[dump], live[dump]) {
				return fail()
			}
			foundMetadata = true
			route.Files = append(route.Files, current)
		case strings.HasPrefix(original.Name, dataPrefix):
			if !matches {
				return fail()
			}
			dataFiles++
			route.Files = append(route.Files, current)
		case strings.HasPrefix(original.Name, chunkPrefix):
			if matches {
				if chunk, err := parseRetentionChunk(growthMetadataObject(current), prefix, r.replica, now); err == nil {
					chunks = append(chunks, chunk)
				}
			}
		}
	}
	if !foundMetadata || dataFiles == 0 {
		return fail()
	}
	slices.SortFunc(chunks, func(a, b retention.Chunk) int {
		if n := a.Start.Compare(b.Start); n != 0 {
			return n
		}
		if a.StartIncrement < b.StartIncrement {
			return -1
		}
		if a.StartIncrement > b.StartIncrement {
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	cursor := retentionPBMTime{r.base.Seconds, r.base.Increment}
	point := retentionPBMTime{r.point, 0}
	for _, chunk := range chunks {
		end := retentionPBMTime{uint32(chunk.End.Unix()), chunk.EndIncrement}
		if !cursor.before(end) {
			continue
		}
		start := retentionPBMTime{uint32(chunk.Start.Unix()), chunk.StartIncrement}
		if cursor.before(start) {
			return fail()
		}
		route.Files = append(route.Files, live[chunk.Name])
		cursor = end
		if !cursor.before(point) {
			break
		}
	}
	if cursor.before(point) {
		return fail()
	}
	slices.SortFunc(route.Files, func(a, b RestoreObject) int { return strings.Compare(a.Name, b.Name) })
	return route, nil
}

type growthAvailabilityReads struct {
	storage  func(context.Context, growthStorageTarget) (growthStorageSnapshot, error)
	metadata func(context.Context, RestoreObject) ([]byte, error)
}

func observeGrowthAvailability(ctx context.Context, source *diskGrowthSource, r *diskGrowthRecovery, clock func() time.Time, ttl time.Duration, read growthAvailabilityReads) (diskGrowthAvailability, error) {
	fail := func() (diskGrowthAvailability, error) { return diskGrowthAvailability{}, errGrowthAvailability }
	if ctx == nil || ctx.Err() != nil || source == nil || r == nil || r.records == nil || clock == nil || ttl <= 0 || read.storage == nil || read.metadata == nil || !storageSHA256Pattern.MatchString(r.digest) || r.review.ApplyOperationID != source.approval.Scope().OperationID || r.bucket.Identity.Project != source.inputs.Project {
		return fail()
	}
	started := clock().UTC()
	until := started.Add(ttl)
	if r.validUntil.Before(until) {
		until = r.validUntil
	}
	current := func() bool {
		now := clock().UTC()
		return ctx.Err() == nil && iamValidUTC(now) && !now.Before(started) && !now.Before(r.verifiedAt) && now.Before(until) && source.unchanged() && r.records.unchanged()
	}
	if !current() {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(clock().UTC()))
	defer cancel()
	target := r.storageTarget(source)
	if !target.valid() {
		return fail()
	}
	before, err := read.storage(ctx, target)
	if err != nil || before.growthStorageTarget != target || !current() {
		return fail()
	}
	var object RestoreObject
	for _, o := range r.originalObjects {
		if o.Name == r.review.Backup.MetadataObject && o.Generation == r.review.Backup.MetadataGeneration {
			object = o
		}
	}
	if !object.validIn(target.Bucket, strings.TrimSuffix(r.review.Source.Prefix, "/")+"/") {
		return fail()
	}
	raw, err := read.metadata(ctx, object)
	defer clear(raw)
	if err != nil || !current() {
		return fail()
	}
	route, err := selectGrowthRecoveryRoute(r, before, raw, clock().UTC())
	if err != nil {
		return fail()
	}
	after, err := read.storage(ctx, target)
	if err != nil || after.growthStorageTarget != target || !current() {
		return fail()
	}
	second, err := selectGrowthRecoveryRoute(r, after, raw, clock().UTC())
	if err != nil || !sameGrowthRecord(route, second) || !current() {
		return fail()
	}
	files, err := json.Marshal(source.files)
	if err != nil {
		return fail()
	}
	return diskGrowthAvailability{r.digest, backupHash(files), route, started, until}, nil
}

func (c *ReadClient) readDiskGrowthAvailability(ctx context.Context, runtime sdkRuntime, source *diskGrowthSource, r *diskGrowthRecovery) (diskGrowthAvailability, error) {
	if c == nil || c.boundary == nil || r == nil {
		return diskGrowthAvailability{}, errGrowthAvailability
	}
	return observeGrowthAvailability(ctx, source, r, c.clock, c.evidenceTTL, growthAvailabilityReads{
		storage: func(ctx context.Context, target growthStorageTarget) (growthStorageSnapshot, error) {
			return c.readGrowthStorage(ctx, runtime, target)
		},
		metadata: func(ctx context.Context, object RestoreObject) ([]byte, error) {
			return c.readRestoreObject(ctx, runtime, r.review.Account, r.review.Project, r.bucket.Identity.Name, strings.TrimSuffix(r.review.Source.Prefix, "/")+"/", object)
		},
	})
}
