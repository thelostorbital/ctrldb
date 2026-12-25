// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

const backupPITRObjectProjection = "json(bucket,name,generation,metageneration,size,crc32c,timeCreated,updated,contentEncoding,softDeleteTime,hardDeleteTime)"

// BackupPITRObjectObservation records current GCS metadata for a recorded PBM
// chunk. CRC32C is provider metadata, not a downloaded-byte integrity check.
// This does not grant mutation/deletion authority or prove a complete backup.
type BackupPITRObjectObservation struct {
	Bucket                                     control.BucketDescriptor
	Object, Generation, Metageneration, CRC32C string
	Size                                       int64
	CreatedAt, UpdatedAt, ObservedAt           time.Time
	BridgeSHA256, BucketSettingsSHA256         string
}

type backupPITRObjectWire struct {
	Bucket         string `json:"bucket"`
	Name           string `json:"name"`
	Generation     string `json:"generation"`
	Metageneration string `json:"metageneration"`
	Size           string `json:"size"`
	CRC32C         string `json:"crc32c"`
	Created        string `json:"timeCreated"`
	Updated        string `json:"updated"`
	Encoding       string `json:"contentEncoding,omitempty"`
	SoftDeleted    string `json:"softDeleteTime,omitempty"`
	HardDeleted    string `json:"hardDeleteTime,omitempty"`
}

// limit bounds the stored object; PBM's recorded size is the decoded length
// (see pbmChunkStoredLimit), so it is never compared with the stored size.
func parseBackupPITRObject(raw []byte, bucket control.BucketDescriptor, name string, limit int64, now time.Time) (BackupPITRObjectObservation, error) {
	fail := func() (BackupPITRObjectObservation, error) { return BackupPITRObjectObservation{}, errBackupDeny }
	var w backupPITRObjectWire
	if len(raw) > 16<<10 || decodeNetworkProviderJSON(raw, &w) != nil || !backupAuditExactJSON(raw, "bucket name generation metageneration size crc32c timeCreated updated contentEncoding softDeleteTime hardDeleteTime") || w.Bucket != bucket.Identity.Name || w.Name != name || w.Encoding != "" || w.SoftDeleted != "" || w.HardDeleted != "" {
		return fail()
	}
	for _, s := range []string{w.Generation, w.Metageneration, w.Size} {
		n, e := strconv.ParseInt(s, 10, 64)
		if e != nil || n <= 0 || strconv.FormatInt(n, 10) != s {
			return fail()
		}
	}
	n, _ := strconv.ParseInt(w.Size, 10, 64)
	crc, e := base64.StdEncoding.DecodeString(w.CRC32C)
	created, ce := time.Parse(time.RFC3339Nano, w.Created)
	updated, ue := time.Parse(time.RFC3339Nano, w.Updated)
	if n > limit || e != nil || len(crc) != 4 || base64.StdEncoding.EncodeToString(crc) != w.CRC32C || ce != nil || ue != nil || created.Before(bucket.TimeCreated) || updated.Before(created) || updated.After(now) {
		return fail()
	}
	return BackupPITRObjectObservation{Bucket: bucket, Object: name, Generation: w.Generation, Metageneration: w.Metageneration, CRC32C: w.CRC32C, Size: n, CreatedAt: created.UTC(), UpdatedAt: updated.UTC()}, nil
}

// ObserveBackupPITRObject compares two current object reads bracketed by the
// original home bucket's settings and verified account/project. It never lists
// unrelated objects, reads payloads, repairs metadata or creates resources.
// Original backup and bridge must come from durable authenticated host reports.
func (c *ReadClient) ObserveBackupPITRObject(ctx context.Context, account string, r BackupDenyRequest, bucket control.BucketDescriptor, completed hostmongo.BackupSnapshot, bridge hostmongo.PITRBridge) (BackupPITRObjectObservation, error) {
	return c.observeBackupPITRObject(ctx, account, r, bucket, completed, bridge, time.Time{})
}

// Only the byte verifier supplies bindingAt: the later of the bridge and window reports,
// for both of its bracketing reads. This keeps the original immutable host report
// binding throughout that bounded read. Provider/account/bucket observations always use the CURRENT clock, and
// neither the original operation deadline nor any ownership grant is renewed.
func (c *ReadClient) observeBackupPITRObject(ctx context.Context, account string, r BackupDenyRequest, bucket control.BucketDescriptor, completed hostmongo.BackupSnapshot, bridge hostmongo.PITRBridge, bindingAt time.Time) (BackupPITRObjectObservation, error) {
	fail := func() (BackupPITRObjectObservation, error) { return BackupPITRObjectObservation{}, errBackupDeny }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) || r.Class != BackupHome {
		return fail()
	}
	target, e := backupTarget(r)
	if e != nil || bucket.Identity.Name != target.bucket {
		return fail()
	}
	started := c.clock().UTC()
	if bindingAt.IsZero() {
		bindingAt = started
	}
	until := bindingAt.Add(c.evidenceTTL)
	if bindingAt.Location() != time.UTC || started.Before(bindingAt) || !started.Before(until) {
		return fail()
	}
	desired, e := host.RenderProvisionedPBMStorage(r.Configuration)
	if e != nil || completed.ConfigurationSHA256 != desired.SHA256() {
		return fail()
	}
	var manifest struct {
		Spec struct {
			MongoDB struct{ ReplicaSet string }
			PBM     struct{ Bucket, Prefix string }
		}
	}
	if json.Unmarshal(r.Configuration.Manifest().JSON(), &manifest) != nil || !bridge.Found || !bridge.MatchesBackup(completed, manifest.Spec.MongoDB.ReplicaSet, bindingAt) || manifest.Spec.PBM.Bucket != bucket.Identity.Name {
		return fail()
	}
	name := manifest.Spec.PBM.Prefix + "/" + bridge.File
	// No wildcard, generation selector or URL metacharacter can enter the target.
	if len(name) > 1024 || !storageObjectNamePattern.MatchString(bridge.File) {
		return fail()
	}
	result, e := c.observeBackupPITRSelectedObject(ctx, account, r, bucket, name, pbmChunkStoredLimit(bridge.Size), bindingAt)
	if e != nil {
		return fail()
	}
	data, e := json.Marshal(bridge)
	if e != nil {
		return fail()
	}
	result.BridgeSHA256 = backupHash(data)
	return result, nil
}

// The caller binds the exact finalized chunk to authenticated host metadata.
// This shared reader performs only current account/bucket/object checks; it
// neither infers the selected chunk nor renews its original binding window.
// limit bounds the stored object size.
func (c *ReadClient) observeBackupPITRSelectedObject(ctx context.Context, account string, r BackupDenyRequest, bucket control.BucketDescriptor, name string, limit int64, bindingAt time.Time) (BackupPITRObjectObservation, error) {
	fail := func() (BackupPITRObjectObservation, error) { return BackupPITRObjectObservation{}, errBackupDeny }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) || r.Class != BackupHome || limit <= 0 || len(name) > 1024 || !validBackupObjectCharacters(name) {
		return fail()
	}
	target, e := backupTarget(r)
	if e != nil || bucket.Identity.Name != target.bucket {
		return fail()
	}
	started := c.clock().UTC()
	until := bindingAt.Add(c.evidenceTTL)
	if bindingAt.IsZero() || bindingAt.Location() != time.UTC || started.Before(bindingAt) || !started.Before(until) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	fresh := func() bool {
		now := c.clock().UTC()
		ok := ctx.Err() == nil && !now.Before(previous) && now.Before(until)
		previous = now
		return ok
	}
	common, e := c.readIdentity(ctx, commandContext{account: account, project: r.Configuration.Project()})
	if e != nil || common.projectNumber != r.ProjectNumber || !fresh() {
		return fail()
	}
	readBucket := func() (BackupBucketObservation, error) {
		raw, e := c.readBackupBucketMetadata(ctx, common, bucket.Identity.Name)
		if e != nil || !fresh() {
			return BackupBucketObservation{}, errBackupDeny
		}
		b, e := compareBackupBucket(raw, r, bucket, previous)
		b.ObservedAt = started
		return b, e
	}
	before, e := readBucket()
	if e != nil {
		return fail()
	}
	var result BackupPITRObjectObservation
	for i := 0; i < 2; i++ {
		raw, e := c.readBackupPITRObjectMetadata(ctx, common, bucket.Identity.Name, name)
		if e != nil || !fresh() {
			return fail()
		}
		got, e := parseBackupPITRObject(raw, bucket, name, limit, previous)
		if e != nil || i > 0 && got != result {
			return fail()
		}
		result = got
	}
	after, e := readBucket()
	if e != nil || before != after {
		return fail()
	}
	final, e := c.readIdentity(ctx, common)
	if e != nil || final != common || !fresh() {
		return fail()
	}
	result.ObservedAt = started
	result.BucketSettingsSHA256 = before.SettingsSHA256
	return result, nil
}
