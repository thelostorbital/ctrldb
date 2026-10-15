// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"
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
}

func observeOriginalVMMaintenanceRecovery(ctx context.Context, h *originalVMMaintenanceHistory, clock func() time.Time, ttl time.Duration, read vmMaintenanceRecoveryReads) (originalVMMaintenanceRecovery, error) {
	fail := func() (originalVMMaintenanceRecovery, error) {
		return originalVMMaintenanceRecovery{}, errVMMaintenanceRecovery
	}
	if ctx == nil || ctx.Err() != nil || h == nil || clock == nil || ttl <= 0 || ttl > 5*time.Minute || read.protection == nil || read.availability == nil {
		return fail()
	}
	started := clock().UTC()
	if !h.current(started) {
		return fail()
	}
	until := started.Add(ttl)
	for _, bound := range []time.Time{h.review.ValidUntil, h.basis.recovery.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !started.Before(until) {
		return fail()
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
	if err != nil || !current() || protection.ObservedAt.Before(started) || protection.ObservedAt.After(clock().UTC()) {
		return fail()
	}
	if protection.ValidUntil.Before(until) {
		until = protection.ValidUntil
	}
	binding, err := backupConfigurationRequestBinding(b.protection)
	if err != nil || !current() || protection.SourceSHA256 != b.sourceSHA || protection.RequestSHA256 != binding ||
		protection.ValidUntil.After(protection.Access.ValidUntil()) || protection.Access.ObservedAt().Before(protection.ObservedAt) ||
		!protection.Access.MatchesConfiguration(b.protection, s.inputs.Account, clock().UTC()) {
		return fail()
	}
	availability, err := read.availability(ctx)
	if err != nil || !current() || availability.ObservedAt.Before(started) || availability.ObservedAt.After(clock().UTC()) {
		return fail()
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
		return fail()
	}
	routeRaw, err := json.Marshal(availability.Route)
	if err != nil || !current() {
		return fail()
	}
	result := originalVMMaintenanceRecovery{h.digest, b.sourceSHA, r.digest, backupHash(routeRaw), protection.Access.SHA256(), started, until}
	if !result.current(h, clock().UTC()) {
		return fail()
	}
	return result, nil
}

func (c *ReadClient) readOriginalVMMaintenanceRecovery(ctx context.Context, h *originalVMMaintenanceHistory) (originalVMMaintenanceRecovery, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || h == nil || !h.current(c.clock().UTC()) {
		return originalVMMaintenanceRecovery{}, errVMMaintenanceRecovery
	}
	runtime, err := c.sdkRuntime(ctx)
	if err != nil {
		return originalVMMaintenanceRecovery{}, errVMMaintenanceRecovery
	}
	return observeOriginalVMMaintenanceRecovery(ctx, h, c.clock, c.evidenceTTL, vmMaintenanceRecoveryReads{
		protection: func(ctx context.Context) (diskGrowthProtection, error) {
			return c.readDiskGrowthProtection(ctx, h.basis.source)
		},
		availability: func(ctx context.Context) (diskGrowthAvailability, error) {
			return c.readDiskGrowthAvailability(ctx, runtime, h.basis.source, h.basis.recovery)
		},
	})
}
