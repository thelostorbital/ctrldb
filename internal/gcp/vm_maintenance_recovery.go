// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

var errVMMaintenanceRecovery = errors.New("VM maintenance requires fresh availability and protection of the rehearsed recovery route")

// originalVMMaintenanceRecovery is a short-lived read-only observation. It
// cannot authorize a service signal or a cloud stop: pricing, current VM and
// guest identity, approval, ownership and a final pre-effect read are separate.
type originalVMMaintenanceRecovery struct {
	historyDigest, sourceSHA, recoverySHA, routeSHA, protectionSHA string
	observedAt, validUntil                                         time.Time
}

func (v originalVMMaintenanceRecovery) current(h *originalVMMaintenanceHistory, now time.Time) bool {
	return h != nil && h.current(now) && v.historyDigest == h.digest && v.sourceSHA == h.basis.sourceSHA &&
		v.recoverySHA == h.basis.recovery.digest && storageSHA256Pattern.MatchString(v.routeSHA) &&
		storageSHA256Pattern.MatchString(v.protectionSHA) && iamValidUTC(v.observedAt) &&
		!now.Before(v.observedAt) && now.Before(v.validUntil) && !v.validUntil.After(h.review.ValidUntil) &&
		!v.validUntil.After(h.basis.recovery.validUntil)
}

type vmMaintenanceRecoveryReads struct {
	protection   func(context.Context) (diskGrowthProtection, error)
	availability func(context.Context) (diskGrowthAvailability, error)
	drStorage    func(context.Context, growthStorageTarget) (growthStorageSnapshot, error)
	drMetadata   func(context.Context, RestoreObject) ([]byte, error)
}

// Match every selected, rehearsed home object in the original DR bucket. The
// metadata body is read separately; size and CRC for the other objects remain
// provider metadata comparisons, not independent byte verification.
func maintenanceDRRoute(snapshot growthStorageSnapshot, target growthStorageTarget, route growthRecoveryRoute, metadataName string, now time.Time) (RestoreObject, bool) {
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return RestoreObject{}, false
	}
	parsed, err := parseGrowthStorage(raw, target, now)
	if err != nil || len(route.Files) == 0 || !storageSHA256Pattern.MatchString(route.MetadataSHA256) || metadataName == "" {
		return RestoreObject{}, false
	}
	objects := make(map[string]RestoreObject, len(parsed.Objects))
	for _, object := range parsed.Objects {
		objects[object.Name] = object
	}
	var metadata RestoreObject
	for _, home := range route.Files {
		copy, ok := objects[home.Name]
		if !ok || home.Bucket == target.Bucket || copy.Bucket != target.Bucket || copy.Name != home.Name ||
			copy.Size != home.Size || copy.CRC32C != home.CRC32C || copy.TimeCreated.Before(home.TimeCreated) {
			return RestoreObject{}, false
		}
		if home.Name == metadataName {
			if metadata.Name != "" {
				return RestoreObject{}, false
			}
			metadata = copy
		}
	}
	return metadata, metadata.Name != ""
}

func observeOriginalVMMaintenanceRecovery(ctx context.Context, h *originalVMMaintenanceHistory, clock func() time.Time, ttl time.Duration, read vmMaintenanceRecoveryReads) (originalVMMaintenanceRecovery, error) {
	// Refusals are numbered in source order ("recovery read step N").
	fail := func(step int) (originalVMMaintenanceRecovery, error) {
		return originalVMMaintenanceRecovery{}, refusalError{errVMMaintenanceRecovery, fmt.Sprintf("recovery read step %d", step)}
	}
	if ctx == nil || ctx.Err() != nil || h == nil || clock == nil || ttl <= 0 || ttl > observation.MaxEvidenceLifetime || read.protection == nil || read.availability == nil || read.drStorage == nil || read.drMetadata == nil {
		return fail(1)
	}
	started := clock().UTC()
	if !h.current(started) {
		return fail(2)
	}
	until := started.Add(ttl)
	for _, bound := range []time.Time{h.review.ValidUntil, h.basis.recovery.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !started.Before(until) {
		return fail(3)
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	current := func() bool {
		now := clock().UTC()
		valid := ctx.Err() == nil && !now.Before(previous) && now.Before(until) && h.current(now)
		previous = now
		return valid
	}
	b, s, r := h.basis, h.basis.source, h.basis.recovery
	protection, err := read.protection(ctx)
	if err != nil {
		return originalVMMaintenanceRecovery{}, refusalError{errVMMaintenanceRecovery, refusalStage("recovery read step 4", err)}
	}
	if !current() || protection.ObservedAt.Before(started) || protection.ObservedAt.After(clock().UTC()) {
		return fail(4)
	}
	if protection.ValidUntil.Before(until) {
		until = protection.ValidUntil
	}
	binding, err := backupConfigurationRequestBinding(b.protection)
	if err != nil || !current() || protection.SourceSHA256 != b.sourceSHA || protection.RequestSHA256 != binding ||
		protection.ValidUntil.After(protection.Access.ValidUntil()) || protection.Access.ObservedAt().Before(protection.ObservedAt) ||
		!protection.Access.MatchesConfiguration(b.protection, s.inputs.Account, clock().UTC()) {
		return fail(5)
	}
	availability, err := read.availability(ctx)
	if err != nil || !current() || availability.ObservedAt.Before(started) || availability.ObservedAt.After(clock().UTC()) {
		return fail(6)
	}
	if availability.ValidUntil.Before(until) {
		until = availability.ValidUntil
	}
	now := clock().UTC()
	bucket := availability.Route.Bucket
	created, err := time.Parse(time.RFC3339Nano, bucket.CreatedAt)
	if err != nil || !current() || availability.SourceSHA256 != b.sourceSHA || availability.RecoverySHA256 != r.digest ||
		availability.ValidUntil.After(r.validUntil) || len(availability.Route.Files) == 0 ||
		availability.Route.Base != r.base || availability.Route.Point != r.point ||
		!storageSHA256Pattern.MatchString(availability.Route.MetadataSHA256) ||
		bucket.Name != r.bucket.Identity.Name || bucket.ProjectNumber != s.number ||
		bucket.Generation != strconv.FormatInt(r.bucket.Generation, 10) || !created.Equal(r.bucket.TimeCreated) ||
		!protection.Access.MatchesConfiguration(b.protection, s.inputs.Account, now) {
		return fail(7)
	}
	drBucket, err := s.originalBackupBucket("dr-backup")
	if err != nil || drBucket.Identity.Name == bucket.Name || drBucket.Identity.Project != s.inputs.Project || !current() {
		return fail(8)
	}
	drTarget := growthStorageTarget{retentionStorageTarget: retentionStorageTarget{Account: s.inputs.Account, Project: s.inputs.Project,
		ProjectNumber: s.number, Bucket: drBucket.Identity.Name, Generation: strconv.FormatInt(drBucket.Generation, 10),
		CreatedAt: drBucket.TimeCreated.Format(time.RFC3339Nano)}, Prefix: strings.TrimSuffix(r.review.Source.Prefix, "/") + "/"}
	if !drTarget.valid() {
		return fail(9)
	}
	drBefore, err := read.drStorage(ctx, drTarget)
	if err != nil || !current() {
		return fail(10)
	}
	metadata, ok := maintenanceDRRoute(drBefore, drTarget, availability.Route, r.review.Backup.MetadataObject, clock().UTC())
	if !ok {
		return fail(11)
	}
	drRaw, err := read.drMetadata(ctx, metadata)
	drMetadataMatches := len(drRaw) > 0 && len(drRaw) <= 1<<20 && backupHash(drRaw) == availability.Route.MetadataSHA256
	clear(drRaw)
	if err != nil || !drMetadataMatches || !current() {
		return fail(12)
	}
	drAfter, err := read.drStorage(ctx, drTarget)
	if err != nil || !current() || !sameGrowthRecord(drBefore, drAfter) {
		return fail(13)
	}
	secondMetadata, ok := maintenanceDRRoute(drAfter, drTarget, availability.Route, r.review.Backup.MetadataObject, clock().UTC())
	if !ok || secondMetadata != metadata {
		return fail(14)
	}
	routeRaw, err := json.Marshal(struct {
		Home growthRecoveryRoute
		DR   growthStorageSnapshot
	}{availability.Route, drAfter})
	if err != nil || !current() {
		return fail(15)
	}
	result := originalVMMaintenanceRecovery{h.digest, b.sourceSHA, r.digest, backupHash(routeRaw), protection.Access.SHA256(), started, until}
	if !result.current(h, clock().UTC()) {
		return fail(16)
	}
	return result, nil
}

func (c *ReadClient) readOriginalVMMaintenanceRecovery(ctx context.Context, h *originalVMMaintenanceHistory) (originalVMMaintenanceRecovery, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || h == nil || !h.current(c.clock().UTC()) {
		return originalVMMaintenanceRecovery{}, errVMMaintenanceRecovery
	}
	return observeOriginalVMMaintenanceRecovery(ctx, h, c.clock, c.evidenceTTL, vmMaintenanceRecoveryReads{
		protection: func(ctx context.Context) (diskGrowthProtection, error) {
			return c.readDiskGrowthProtection(ctx, h.basis.source)
		},
		availability: func(ctx context.Context) (diskGrowthAvailability, error) {
			return c.readDiskGrowthAvailability(ctx, h.basis.source, h.basis.recovery)
		},
		drStorage: func(ctx context.Context, target growthStorageTarget) (growthStorageSnapshot, error) {
			return c.readGrowthStorage(ctx, target)
		},
		drMetadata: func(ctx context.Context, object RestoreObject) ([]byte, error) {
			return c.readRestoreObject(ctx, h.review.Account, h.review.Project, object.Bucket,
				strings.TrimSuffix(h.basis.recovery.review.Source.Prefix, "/")+"/", object)
		},
	})
}
