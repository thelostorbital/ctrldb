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

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

var errVMMaintenanceCurrentRouteRead = errors.New("VM maintenance current home and DR route is unavailable or changed")

// CurrentVMMaintenanceRouteObservation is read-only metadata evidence for the
// exact host-supplied scheduled backup and paused PITR window. It does not
// prove that all object bytes restore or authorize a database/VM stop.
type CurrentVMMaintenanceRouteObservation struct {
	HistorySHA256, HomeSHA256, DRSHA256, InputSHA256, ByteReceiptSHA256 string
	End                                                                 hostmongo.Timestamp
	ObservedAt, ValidUntil                                              time.Time
	pairs                                                               []maintenanceBytePair
}

type maintenanceCurrentRouteReads struct {
	homeStorage  func(context.Context, growthStorageTarget) (growthStorageSnapshot, error)
	homeMetadata func(context.Context, RestoreObject) ([]byte, error)
	drStorage    func(context.Context, growthStorageTarget) (growthStorageSnapshot, error)
	drMetadata   func(context.Context, RestoreObject) ([]byte, error)
}

func maintenanceCurrentMetadata(snapshot growthStorageSnapshot, target growthStorageTarget, name string, now time.Time) (RestoreObject, error) {
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return RestoreObject{}, errVMMaintenanceCurrentRouteRead
	}
	parsed, err := parseGrowthStorage(raw, target, now)
	if err != nil {
		return RestoreObject{}, errVMMaintenanceCurrentRouteRead
	}
	for _, object := range parsed.Objects {
		if object.Name == name {
			size, err := strconv.ParseInt(object.Size, 10, 64)
			if err == nil && size > 0 && size <= 1<<20 {
				return object, nil
			}
			break
		}
	}
	return RestoreObject{}, errVMMaintenanceCurrentRouteRead
}

// established is zero for the read that establishes a route, or that read's
// start for a confirming re-read (see selectCurrentMaintenanceRoute).
func observeOriginalVMMaintenanceCurrentRoute(ctx context.Context, h *originalVMMaintenanceHistory, input hostoperation.PITRVerificationInput,
	receipt hostoperation.PITRByteVerification, established time.Time, clock func() time.Time, ttl time.Duration, read maintenanceCurrentRouteReads) (CurrentVMMaintenanceRouteObservation, error) {
	// Refusals are numbered in source order ("step N"), fixed text only.
	// lapsed names the bound that ended a current() check, so a refusal says
	// whether evidence expired or a read did not match.
	lapsed := ""
	fail := func(step int) (CurrentVMMaintenanceRouteObservation, error) {
		stage := fmt.Sprintf("step %d", step)
		if lapsed != "" {
			stage += " > " + lapsed
		}
		return CurrentVMMaintenanceRouteObservation{}, refusalError{errVMMaintenanceCurrentRouteRead, stage}
	}
	if ctx == nil || ctx.Err() != nil || h == nil || clock == nil || ttl <= 0 || ttl > observation.MaxEvidenceLifetime ||
		read.homeStorage == nil || read.homeMetadata == nil || read.drStorage == nil || read.drMetadata == nil {
		return fail(1)
	}
	started := clock().UTC()
	evidenceAt := started
	if !established.IsZero() {
		evidenceAt = established
	}
	if !h.current(started) || !receipt.Matches(input, started) || input.Bridge.ObservedAt.Before(input.Window.ObservedAt) || evidenceAt.After(started) {
		return fail(2)
	}
	s, r := h.basis.source, h.basis.recovery
	desired, err := host.RenderProvisionedPBMStorage(h.basis.protection.Home.Configuration)
	if err != nil || !h.current(clock().UTC()) {
		return fail(3)
	}
	homeTarget := r.storageTarget(s)
	drBucket, err := s.originalBackupBucket("dr-backup")
	if err != nil || drBucket.Identity.Name == homeTarget.Bucket || drBucket.Identity.Project != s.inputs.Project {
		return fail(4)
	}
	drTarget := growthStorageTarget{retentionStorageTarget: retentionStorageTarget{Account: s.inputs.Account, Project: s.inputs.Project,
		ProjectNumber: s.number, Bucket: drBucket.Identity.Name, Generation: strconv.FormatInt(drBucket.Generation, 10),
		CreatedAt: drBucket.TimeCreated.Format(time.RFC3339Nano)}, Prefix: homeTarget.Prefix}
	if !homeTarget.valid() || !drTarget.valid() || input.Completed.ConfigurationSHA256 != desired.SHA256() ||
		receipt.Bucket != homeTarget.Bucket || receipt.Object != homeTarget.Prefix+input.Bridge.File ||
		receipt.ObservedAt.Before(input.Bridge.ObservedAt) {
		return fail(5)
	}
	until := started.Add(ttl)
	for _, bound := range []time.Time{h.review.ValidUntil, r.validUntil, receipt.ValidUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !started.Before(until) {
		return fail(6)
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	current := func() bool {
		now := clock().UTC()
		switch {
		case ctx.Err() != nil:
			lapsed = "read deadline"
		case now.Before(previous):
			lapsed = "clock moved backwards"
		case !now.Before(until):
			lapsed = "evidence window ended"
		case !h.current(now):
			lapsed = "maintenance history no longer current"
		case !receipt.Matches(input, now):
			lapsed = "PITR byte receipt no longer current"
		}
		previous = now
		return lapsed == ""
	}
	if !current() {
		return fail(7)
	}
	metadataName := strings.TrimSuffix(homeTarget.Prefix, "/") + "/" + input.Completed.Name + ".pbm.json"
	homeBefore, err := read.homeStorage(ctx, homeTarget)
	if err != nil || !current() {
		return fail(8)
	}
	homeObject, err := maintenanceCurrentMetadata(homeBefore, homeTarget, metadataName, clock().UTC())
	if err != nil || !current() {
		return fail(9)
	}
	homeMetadata, err := read.homeMetadata(ctx, homeObject)
	if err != nil || !current() {
		clear(homeMetadata)
		return fail(10)
	}
	defer clear(homeMetadata)
	homeRoute, err := selectCurrentMaintenanceRoute(homeBefore, homeTarget, homeMetadata, input, receipt,
		desired.SHA256(), r.replica, r.review.Source.Member, started, evidenceAt)
	if err != nil {
		return CurrentVMMaintenanceRouteObservation{}, refusalError{errVMMaintenanceCurrentRouteRead, refusalStage("step 11", err)}
	}
	if !current() {
		return fail(11)
	}
	homeAfter, err := read.homeStorage(ctx, homeTarget)
	if err != nil || !current() {
		return fail(12)
	}
	secondHome, err := selectCurrentMaintenanceRoute(homeAfter, homeTarget, homeMetadata, input, receipt,
		desired.SHA256(), r.replica, r.review.Source.Member, started, evidenceAt)
	if err != nil || !sameGrowthRecord(homeRoute, secondHome) || !current() {
		return fail(13)
	}
	drBefore, err := read.drStorage(ctx, drTarget)
	if err != nil || !current() {
		return fail(14)
	}
	drObject, ok := maintenanceDRRoute(drBefore, drTarget, homeRoute.Home, metadataName, clock().UTC())
	if !ok || !current() {
		return fail(15)
	}
	drMetadata, err := read.drMetadata(ctx, drObject)
	drMatches := len(drMetadata) > 0 && len(drMetadata) <= 1<<20 && backupHash(drMetadata) == homeRoute.Home.MetadataSHA256
	clear(drMetadata)
	if err != nil || !drMatches || !current() {
		return fail(16)
	}
	drAfter, err := read.drStorage(ctx, drTarget)
	if err != nil || !sameGrowthRecord(drBefore, drAfter) || !current() {
		return fail(17)
	}
	secondDRObject, ok := maintenanceDRRoute(drAfter, drTarget, homeRoute.Home, metadataName, clock().UTC())
	if !ok || secondDRObject != drObject || !current() {
		return fail(18)
	}
	homeFinal, err := read.homeStorage(ctx, homeTarget)
	if err != nil || !current() {
		return fail(19)
	}
	thirdHome, err := selectCurrentMaintenanceRoute(homeFinal, homeTarget, homeMetadata, input, receipt,
		desired.SHA256(), r.replica, r.review.Source.Member, started, evidenceAt)
	if err != nil || !sameGrowthRecord(homeRoute, thirdHome) || !current() {
		return fail(20)
	}
	homeRaw, homeErr := json.Marshal(homeRoute)
	drRaw, drErr := json.Marshal(drAfter)
	if homeErr != nil || drErr != nil || !current() {
		return fail(21)
	}
	drObjects := make(map[string]RestoreObject, len(drAfter.Objects))
	for _, object := range drAfter.Objects {
		drObjects[object.Name] = object
	}
	pairs := make([]maintenanceBytePair, 0, len(homeRoute.Home.Files))
	for _, home := range homeRoute.Home.Files {
		dr, found := drObjects[home.Name]
		if !found || home.Name != dr.Name || home.Size != dr.Size || home.CRC32C != dr.CRC32C {
			return fail(22)
		}
		pairs = append(pairs, maintenanceBytePair{Home: home, DR: dr})
	}
	return CurrentVMMaintenanceRouteObservation{h.digest, backupHash(homeRaw), backupHash(drRaw), homeRoute.InputSHA256,
		homeRoute.ByteReceiptSHA256, homeRoute.End, started, until, pairs}, nil
}

// readOriginalVMMaintenanceCurrentRoute reads home/DR objects for host data
// that a future authenticated controller exchange must supply. It cannot
// dispatch a host or cloud maintenance operation.
func (c *ReadClient) readOriginalVMMaintenanceCurrentRoute(ctx context.Context, h *originalVMMaintenanceHistory,
	input hostoperation.PITRVerificationInput, receipt hostoperation.PITRByteVerification, established time.Time) (CurrentVMMaintenanceRouteObservation, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || h == nil || !h.current(c.clock().UTC()) {
		return CurrentVMMaintenanceRouteObservation{}, errVMMaintenanceCurrentRouteRead
	}
	return observeOriginalVMMaintenanceCurrentRoute(ctx, h, input, receipt, established, c.clock, c.evidenceTTL, maintenanceCurrentRouteReads{
		homeStorage: func(ctx context.Context, target growthStorageTarget) (growthStorageSnapshot, error) {
			return c.readGrowthStorage(ctx, target)
		},
		homeMetadata: func(ctx context.Context, object RestoreObject) ([]byte, error) {
			return c.readRestoreObject(ctx, h.review.Account, h.review.Project, object.Bucket,
				h.basis.recovery.storageTarget(h.basis.source).Prefix, object)
		},
		drStorage: func(ctx context.Context, target growthStorageTarget) (growthStorageSnapshot, error) {
			return c.readGrowthStorage(ctx, target)
		},
		drMetadata: func(ctx context.Context, object RestoreObject) ([]byte, error) {
			return c.readRestoreObject(ctx, h.review.Account, h.review.Project, object.Bucket,
				h.basis.recovery.storageTarget(h.basis.source).Prefix, object)
		},
	})
}

// OriginalVMMaintenanceClaimedRouteOptions contains detached host claims. A
// caller must authenticate their origin separately before using the result as
// one input to a maintenance admission decision.
type OriginalVMMaintenanceClaimedRouteOptions struct {
	Directory        control.StateDirectory
	Account, Project string
	ReviewJSON       []byte
	Input            hostoperation.PITRVerificationInput
	ByteReceipt      hostoperation.PITRByteVerification
}

// InspectClaimedOriginalVMMaintenanceRoute compares caller-supplied host
// claims with current provider objects. The claims and byte receipt are not
// authenticated by this read-only API; its result gives no stop authority.
func (c *ReadClient) InspectClaimedOriginalVMMaintenanceRoute(ctx context.Context, o OriginalVMMaintenanceClaimedRouteOptions) (CurrentVMMaintenanceRouteObservation, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil ||
		!accountPattern.MatchString(o.Account) || !runProjectPattern.MatchString(o.Project) {
		return CurrentVMMaintenanceRouteObservation{}, errVMMaintenanceCurrentRouteRead
	}
	started := c.clock().UTC()
	h, err := readOriginalVMMaintenanceHistory(o.Directory, o.ReviewJSON, started)
	if err != nil || h.review.Account != o.Account || h.review.Project != o.Project || !h.current(c.clock().UTC()) {
		return CurrentVMMaintenanceRouteObservation{}, errVMMaintenanceCurrentRouteRead
	}
	return c.readOriginalVMMaintenanceCurrentRoute(ctx, h, o.Input, o.ByteReceipt, time.Time{})
}
