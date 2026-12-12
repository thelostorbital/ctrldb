// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// VerifyBackupPITRWindowEndBytes streams the exact selected window-end chunk
// generation under an explicit byte cap and requires its s2-decoded length to
// equal the chunk's PBM size. Both metadata brackets bypass read reuse. It does
// not authenticate the host claim, prove oplog contents or restore,
// alter PITR, write payloads to disk, or grant credential mutation authority.
func (c *ReadClient) VerifyBackupPITRWindowEndBytes(ctx context.Context, account string, r BackupDenyRequest, bucket control.BucketDescriptor, original hostmongo.BackupSnapshot, input hostmongo.PITRWindowEnd, maxBytes int64) (hostoperation.PITRWindowEndByteVerification, error) {
	fail := func() (hostoperation.PITRWindowEndByteVerification, error) {
		return hostoperation.PITRWindowEndByteVerification{}, errBackupDeny
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || maxBytes <= 0 || maxBytes > 1<<40 || input.Chunk.Size <= 0 || !accountPattern.MatchString(account) || r.Class != BackupHome {
		return fail()
	}
	started := c.clock().UTC()
	desired, err := host.RenderProvisionedPBMStorage(r.Configuration)
	if err != nil || original.ConfigurationSHA256 != desired.SHA256() {
		return fail()
	}
	var manifest struct {
		Spec struct {
			MongoDB struct{ ReplicaSet string }
			PBM     struct{ Bucket, Prefix string }
		}
	}
	if json.Unmarshal(r.Configuration.Manifest().JSON(), &manifest) != nil || !input.MatchesBackup(original, manifest.Spec.MongoDB.ReplicaSet, started) || manifest.Spec.PBM.Bucket != bucket.Identity.Name {
		return fail()
	}
	name := manifest.Spec.PBM.Prefix + "/" + input.Chunk.File
	if len(name) > 1024 || !storageObjectNamePattern.MatchString(input.Chunk.File) {
		return fail()
	}
	until := started.Add(min(c.evidenceTTL, 2*time.Minute))
	ctx, cancel := context.WithTimeout(withFreshReads(ctx), until.Sub(started))
	defer cancel()
	previous := started
	current := func() bool {
		now := c.clock().UTC()
		ok := ctx.Err() == nil && !now.Before(previous) && now.Before(until)
		previous = now
		return ok
	}
	// The chunk's PBM size is its decoded length; the stored object is bounded
	// by maxBytes and the s2 framing limit, and its decoded length must match.
	limit := min(maxBytes, pbmChunkStoredLimit(input.Chunk.Size))
	before, err := c.observeBackupPITRSelectedObject(ctx, account, r, bucket, name, limit, started)
	if err != nil || !current() {
		return fail()
	}
	target := backupObjectReadTarget{account, r.Configuration.Project(), before.Bucket.Identity.Name, before.Object, before.Generation, before.Size, before.CRC32C, input.Chunk.Size}
	digest, err := c.hashBackupObject(ctx, target, c.commandTimeout)
	if err != nil || !current() {
		return fail()
	}
	after, err := c.observeBackupPITRSelectedObject(ctx, account, r, bucket, name, limit, started)
	if err != nil || !current() {
		return fail()
	}
	after.ObservedAt = before.ObservedAt
	if before != after || digest.Bytes != before.Size || digest.CRC32C != before.CRC32C || digest.Decoded != input.Chunk.Size || !storageSHA256Pattern.MatchString(digest.SHA256) {
		return fail()
	}
	bucketRaw, err := json.Marshal(bucket)
	if err != nil || !current() {
		return fail()
	}
	proof := hostoperation.PITRWindowEndByteVerification{Schema: "PITRWindowEndByteVerificationV1", InputSHA256: input.SHA256(), Bucket: before.Bucket.Identity.Name,
		BucketDescriptorSHA256: backupHash(bucketRaw), BucketSettingsSHA256: before.BucketSettingsSHA256, Object: before.Object, Generation: before.Generation, Metageneration: before.Metageneration,
		Size: before.Size, DecodedSize: digest.Decoded, CRC32C: before.CRC32C, SHA256: digest.SHA256, ObservedAt: started, VerifiedAt: previous, ValidUntil: until}
	if !proof.Matches(input, original, previous) {
		return fail()
	}
	return proof, nil
}
