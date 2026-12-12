// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

var errVMMaintenanceCurrentBytes = errors.New("current VM maintenance recovery bytes unavailable or changed")

// The two descriptors come from freshly bracketed home and DR inventories,
// not from a caller-selected object name or generation.
type maintenanceBytePair struct {
	Home RestoreObject
	DR   RestoreObject
}

type maintenanceVerifiedPair struct {
	Name, HomeGeneration, DRGeneration, SHA256 string
	Bytes                                      int64
}

// OriginalVMMaintenanceRouteBytes is a short read-only byte comparison for a
// claimed host backup/PITR point. It is not a restore test or a stop permit.
type OriginalVMMaintenanceRouteBytes = vmmaintenance.RouteBytes

type maintenanceByteHash func(context.Context, backupObjectReadTarget) (backupObjectDigest, error)

func verifyCurrentMaintenanceRouteBytes(ctx context.Context, route CurrentVMMaintenanceRouteObservation,
	account, project string, maxBytes int64, clock func() time.Time, hash maintenanceByteHash) (OriginalVMMaintenanceRouteBytes, error) {
	fail := func() (OriginalVMMaintenanceRouteBytes, error) {
		return OriginalVMMaintenanceRouteBytes{}, errVMMaintenanceCurrentBytes
	}
	if ctx == nil || ctx.Err() != nil || clock == nil || hash == nil || maxBytes <= 0 || maxBytes > 1<<40 ||
		len(route.pairs) < 4 || len(route.pairs) > restoreMaxCopyObjects ||
		!storageSHA256Pattern.MatchString(route.HistorySHA256) || !storageSHA256Pattern.MatchString(route.InputSHA256) ||
		!storageSHA256Pattern.MatchString(route.ByteReceiptSHA256) || !storageSHA256Pattern.MatchString(route.HomeSHA256) ||
		!storageSHA256Pattern.MatchString(route.DRSHA256) {
		return fail()
	}
	started := clock().UTC()
	if !iamValidUTC(started) || !iamValidUTC(route.ObservedAt) || !iamValidUTC(route.ValidUntil) ||
		started.Before(route.ObservedAt) || !started.Before(route.ValidUntil) || route.ValidUntil.After(route.ObservedAt.Add(observation.MaxEvidenceLifetime)) {
		return fail()
	}
	until := started.Add(vmmaintenance.MaxRouteBytesLifetime)
	if route.ValidUntil.Before(until) {
		until = route.ValidUntil
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(previous) && now.Before(until)
		previous = now
		return ok
	}
	var selected, verified []maintenanceVerifiedPair
	var total int64
	for i, pair := range route.pairs {
		home, dr := pair.Home, pair.DR
		if i > 0 && route.pairs[i-1].Home.Name >= home.Name || home.Name != dr.Name || home.Bucket == dr.Bucket ||
			home.Size != dr.Size || home.CRC32C != dr.CRC32C || dr.TimeCreated.Before(home.TimeCreated) {
			return fail()
		}
		size, err := strconv.ParseInt(home.Size, 10, 64)
		if err != nil || size <= 0 || size > (maxBytes-total)/2 {
			return fail()
		}
		left := backupObjectReadTarget{account, project, home.Bucket, home.Name, home.Generation, size, home.CRC32C, 0}
		right := backupObjectReadTarget{account, project, dr.Bucket, dr.Name, dr.Generation, size, dr.CRC32C, 0}
		if !left.valid() || !right.valid() || !current() {
			return fail()
		}
		selected = append(selected, maintenanceVerifiedPair{home.Name, home.Generation, dr.Generation, "", size})
		total += 2 * size
	}
	selectedRaw, err := json.Marshal(route.pairs)
	if err != nil || !current() {
		return fail()
	}
	for i, pair := range route.pairs {
		size := selected[i].Bytes
		home := backupObjectReadTarget{account, project, pair.Home.Bucket, pair.Home.Name, pair.Home.Generation, size, pair.Home.CRC32C, 0}
		dr := backupObjectReadTarget{account, project, pair.DR.Bucket, pair.DR.Name, pair.DR.Generation, size, pair.DR.CRC32C, 0}
		left, err := hash(ctx, home)
		if err != nil || !current() || left.Bytes != size || left.CRC32C != home.crc32c || !storageSHA256Pattern.MatchString(left.SHA256) {
			return fail()
		}
		right, err := hash(ctx, dr)
		if err != nil || !current() || right.Bytes != size || right.CRC32C != dr.crc32c || right.SHA256 != left.SHA256 {
			return fail()
		}
		entry := selected[i]
		entry.SHA256 = left.SHA256
		verified = append(verified, entry)
	}
	verifiedRaw, err := json.Marshal(verified)
	if err != nil || !current() {
		return fail()
	}
	proof := OriginalVMMaintenanceRouteBytes{Schema: "OriginalVMMaintenanceRouteBytesV1", HistorySHA256: route.HistorySHA256,
		InputSHA256: route.InputSHA256, ByteReceiptSHA256: route.ByteReceiptSHA256, HomeRouteSHA256: route.HomeSHA256,
		SelectedPairsSHA256: backupHash(selectedRaw), VerifiedPairsSHA256: backupHash(verifiedRaw), Objects: len(verified),
		DownloadedBytes: total, ObservedAt: started, CompletedAt: previous, ValidUntil: until}
	if !proof.ValidAt(previous) {
		return fail()
	}
	return proof, nil
}

// VerifyClaimedOriginalVMMaintenanceRouteBytes independently streams every
// selected home and DR generation and compares their SHA-256, after checking
// each stream against the listed size and CRC32C. It reselects the same route
// afterward. The host input and bridge receipt remain unauthenticated claims;
// a later owner-bound operation must obtain them from the enrolled host and
// repeat protection, lock and guest checks before any service effect.
func (c *ReadClient) VerifyClaimedOriginalVMMaintenanceRouteBytes(ctx context.Context,
	o OriginalVMMaintenanceClaimedRouteOptions, maxBytes int64) (OriginalVMMaintenanceRouteBytes, error) {
	fail := func() (OriginalVMMaintenanceRouteBytes, error) {
		return OriginalVMMaintenanceRouteBytes{}, errVMMaintenanceCurrentBytes
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || c.evidenceTTL > observation.MaxEvidenceLifetime ||
		ctx == nil || ctx.Err() != nil || maxBytes <= 0 || maxBytes > 1<<40 ||
		!accountPattern.MatchString(o.Account) || !runProjectPattern.MatchString(o.Project) {
		return fail()
	}
	started := c.clock().UTC()
	h, err := readOriginalVMMaintenanceHistory(o.Directory, o.ReviewJSON, started)
	if err != nil || h.review.Account != o.Account || h.review.Project != o.Project || !h.current(started) ||
		!o.ByteReceipt.Matches(o.Input, started) {
		return fail()
	}
	return c.verifyOriginalVMMaintenanceRouteBytes(ctx, h, o.Input, o.ByteReceipt, maxBytes)
}

// Owned maintenance retains its validated history. Every route observation still
// checks that history against current journal bytes and time bounds; no provider
// inventory or generation-pinned download is reused from an earlier observation.
func (c *ReadClient) verifyOriginalVMMaintenanceRouteBytes(ctx context.Context, h *originalVMMaintenanceHistory,
	input hostoperation.PITRVerificationInput, receipt hostoperation.PITRByteVerification, maxBytes int64) (OriginalVMMaintenanceRouteBytes, error) {
	fail := func() (OriginalVMMaintenanceRouteBytes, error) {
		return OriginalVMMaintenanceRouteBytes{}, errVMMaintenanceCurrentBytes
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || c.evidenceTTL > observation.MaxEvidenceLifetime ||
		ctx == nil || ctx.Err() != nil || h == nil || maxBytes <= 0 || maxBytes > 1<<40 {
		return fail()
	}
	started := c.clock().UTC()
	if !h.current(started) || !receipt.Matches(input, started) {
		return fail()
	}
	refuse := func(stage string, cause ...error) (OriginalVMMaintenanceRouteBytes, error) {
		for _, c := range cause {
			stage = refusalStage(stage, c)
		}
		return OriginalVMMaintenanceRouteBytes{}, refusalError{errVMMaintenanceCurrentBytes, stage}
	}
	// The first read judges the host's window and bridge evidence when the PITR
	// byte receipt established it, as the confirming read below judges it when
	// the first read did (owner decision 2026-12-05). At live speed a request
	// renewal and the byte verification put this read about a minute after the
	// host's observation, beyond the evidence's 30 seconds; PITR is paused and
	// drained, so the reviewed chunks cannot change meanwhile (live restarts
	// 74e85424, 5fe35948, 92066638: route selection step 1).
	first, err := c.readOriginalVMMaintenanceCurrentRoute(ctx, h, input, receipt, receipt.ObservedAt)
	if err != nil || len(first.pairs) == 0 {
		return refuse("first route read", err)
	}
	proof, err := verifyCurrentMaintenanceRouteBytes(ctx, first, h.review.Account, h.review.Project, maxBytes, c.clock,
		func(ctx context.Context, target backupObjectReadTarget) (backupObjectDigest, error) {
			return c.hashBackupObject(ctx, target, c.commandTimeout)
		})
	if err != nil || ctx.Err() != nil {
		return refuse("object digests")
	}
	// The confirming read judges the host's window evidence when the first
	// read established the route (owner decision 2026-12-05): the first read
	// judged it when the PITR byte receipt established it, so both use that
	// moment (live restart d2250af0 refused the confirming read at route
	// selection step 1 when it used the first read's start).
	second, err := c.readOriginalVMMaintenanceCurrentRoute(ctx, h, input, receipt, receipt.ObservedAt)
	now := c.clock().UTC()
	switch {
	case err != nil:
		return refuse("second route read", err)
	case ctx.Err() != nil || !now.Before(proof.ValidUntil):
		return refuse("route proof expired")
	case !h.current(now):
		return refuse("history")
	case !receipt.Matches(input, now):
		return refuse("PITR receipt expired")
	case first.HistorySHA256 != second.HistorySHA256 || first.InputSHA256 != second.InputSHA256 || first.ByteReceiptSHA256 != second.ByteReceiptSHA256 ||
		first.HomeSHA256 != second.HomeSHA256 || first.End != second.End || !slices.Equal(first.pairs, second.pairs):
		return refuse("route changed")
	case second.ObservedAt.Before(proof.CompletedAt) || now.Before(second.ObservedAt) || !now.Before(second.ValidUntil):
		return refuse("second route expired")
	}
	if second.ValidUntil.Before(proof.ValidUntil) {
		proof.ValidUntil = second.ValidUntil
	}
	proof.CompletedAt = now
	if !proof.ValidAt(now) {
		return refuse("route proof window")
	}
	return proof, nil
}
