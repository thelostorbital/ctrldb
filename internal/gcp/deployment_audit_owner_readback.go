// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// These inputs must come from the provider's one admitted insertion. This
// reader never imports saved object-creation custody or elects/adopts an owner.
// The controller must already have durably preserved the direct response.
func (c *ReadClient) verifyCreatedAuditOwnerReadback(ctx context.Context, runtime sdkRuntime, target sdkDeploymentAuditOwnerInsertTarget, access deploymentAuditOwnerAccess, response []byte, dispatched, received time.Time) (control.ObjectDescriptor, []byte, time.Time, error) {
	fail := func() (control.ObjectDescriptor, []byte, time.Time, error) {
		return control.ObjectDescriptor{}, nil, time.Time{}, errDeploymentAuditOwnerInsert
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	target.Content = bytes.Clone(target.Content)
	response = bytes.Clone(response)
	if _, err := parseDeploymentAuditOwnerSubmission(response, target, dispatched, received); err != nil {
		return fail()
	}
	bucket, err := auditSubmissionFromCreation(target.Creation.JSON(), target.Approval, c.clock().UTC())
	if err != nil || bucket.original.Identity.Name != target.Bucket {
		return fail()
	}
	return c.readSubmittedAuditOwner(ctx, runtime, target.Approval, bucket, access, access, target.Object, target.Content, response, dispatched, received)
}

// Provider readback only. The wrapper above binds opaque controller custody;
// a matching resource, parsed submission or access receipt alone cannot do so.
// Original admission must cover the actual dispatch; current admission must cover
// this read. Refreshing access never changes creation time or the original guard.
// Both current metadata reads must identify the original generation, even if an
// older generation remains readable after an intervening replacement/deletion.
func (c *ReadClient) readSubmittedAuditOwner(ctx context.Context, runtime sdkRuntime, a control.DeploymentApproval, bucket auditBucketSubmission, originalAccess, access deploymentAuditOwnerAccess, object string, content, response []byte, dispatched, received time.Time) (control.ObjectDescriptor, []byte, time.Time, error) {
	fail := func() (control.ObjectDescriptor, []byte, time.Time, error) {
		return control.ObjectDescriptor{}, nil, time.Time{}, errDeploymentAuditOwnerInsert
	}
	if c == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) {
		return fail()
	}
	started := c.clock().UTC()
	content = bytes.Clone(content)
	response = bytes.Clone(response)
	bucket.target.Body = bytes.Clone(bucket.target.Body)
	bucket.response = bytes.Clone(bucket.response)
	access.guard.Original = bytes.Clone(access.guard.Original)
	access.document = bytes.Clone(access.document)
	profile, _, err := auditOwnerAccessTarget(a, bucket, object, started)
	if err != nil || !a.ValidAt(dispatched) || !a.ValidAt(received) || dispatched.Before(bucket.receivedAt) || !originalAccess.freshFor(a, bucket.original, object, content, originalAccess.guard, dispatched) || !originalAccess.freshFor(a, bucket.original, object, content, originalAccess.guard, received) || originalAccess.guardSHA256 != access.guardSHA256 || received.After(started) || !access.freshFor(a, bucket.original, object, content, access.guard, started) {
		return fail()
	}
	descriptor, err := parseDeploymentObjectSubmission(response, profile.Name, object, 0, content, dispatched, received)
	if err != nil || descriptor.TimeCreated.Before(bucket.original.TimeCreated) {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	if access.validUntil.Before(until) {
		until = access.validUntil
	}
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	now := c.clock().UTC()
	if now.Before(started) || !now.Before(until) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(now))
	defer cancel()
	previous := now
	fresh := func() bool {
		at := c.clock().UTC()
		ok := ctx.Err() == nil && !at.Before(previous) && at.Before(until) && access.freshFor(a, bucket.original, object, content, access.guard, at)
		previous = at
		return ok
	}
	readIdentity := func(expected commandContext) (commandContext, error) {
		if !fresh() {
			return commandContext{}, errDeploymentAuditOwnerInsert
		}
		identity, guard, err := c.readSDKGuardedIdentity(ctx, runtime, expected, access.guard)
		if err != nil || backupHash(guard) != access.guardSHA256 || !fresh() {
			return commandContext{}, errDeploymentAuditOwnerInsert
		}
		return identity, nil
	}
	common, err := readIdentity(commandContext{account: a.Scope().Account, project: a.Scope().Project, projectNumber: bucket.projectNumber})
	if err != nil || common.projectNumber != bucket.projectNumber {
		return fail()
	}
	readBucket := func() ([]byte, error) {
		if !fresh() {
			return nil, errDeploymentAuditOwnerInsert
		}
		raw, err := c.run(ctx, "DeploymentAuditOwnerReadbackBucketV1", globalArguments(common, "storage", "buckets", "describe", "gs://"+profile.Name, "--raw", "--format="+strings.TrimSuffix(backupBucketProjection, ")")+",labels)"))
		if err != nil || !fresh() {
			return nil, errDeploymentAuditOwnerInsert
		}
		digest, err := compareReviewedInitialBucket(raw, profile, bucket.original, bucket.target.Body, bucket.projectNumber, previous, "0")
		if err != nil || digest != bucket.settingsSHA256 {
			return nil, errDeploymentAuditOwnerInsert
		}
		return raw, nil
	}
	bucketBefore, err := readBucket()
	if err != nil {
		return fail()
	}
	readMetadata := func() ([]byte, error) {
		if !fresh() {
			return nil, errDeploymentAuditOwnerInsert
		}
		raw, observed, exists, err := c.readDeploymentLockMetadata(ctx, runtime, sdkRecordReadTarget{Account: common.account, Project: common.project, Bucket: profile.Name, Object: object, Mode: "get"})
		if err != nil || !fresh() || !exists || observed != descriptor {
			return nil, errDeploymentAuditOwnerInsert
		}
		return raw, nil
	}
	before, err := readMetadata()
	if err != nil {
		return fail()
	}
	pinned := objectURL(profile.Name, object) + "#" + strconv.FormatUint(uint64(descriptor.Generation), 10)
	media, err := c.run(ctx, "DeploymentAuditOwnerPinnedReadV1", globalArguments(common, "storage", "cat", pinned))
	if err != nil || !fresh() || !descriptor.MatchesContent(media) || !bytes.Equal(content, media) {
		return fail()
	}
	after, err := readMetadata()
	if err != nil {
		return fail()
	}
	bucketAfter, err := readBucket()
	if err != nil {
		return fail()
	}
	final, err := readIdentity(common)
	if err != nil || final != common || !fresh() {
		return fail()
	}
	proof, err := json.Marshal(struct {
		Schema                                                           string
		Scope                                                            control.DeploymentOwnershipScope
		Original                                                         control.BucketDescriptor
		Object, ContentSHA256, ResponseSHA256, AccessSHA256, GuardSHA256 string
		Descriptor                                                       control.ObjectDescriptor
		Before, After, BucketBefore, BucketAfter                         json.RawMessage
		DispatchedAt, ReceivedAt, ObservedAt, ValidUntil                 time.Time
	}{"DeploymentAuditOwnerReadbackV1", a.Scope(), bucket.original, object, backupHash(content), backupHash(response), backupHash(access.document), access.guardSHA256, descriptor, before, after, bucketBefore, bucketAfter, dispatched, received, started, until})
	if err != nil || !fresh() {
		return fail()
	}
	return descriptor, proof, until, nil
}
