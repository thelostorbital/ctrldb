// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

type auditBucketCreationVerification struct {
	Schema                                           string
	Target                                           sdkAuditBucketInsertTarget
	ProjectNumber, SettingsSHA256                    string
	DispatchedAt, ReceivedAt, ObservedAt, ValidUntil time.Time
	OriginalResponse                                 []byte
	Observations                                     [][]byte
}

// verifySubmittedAuditBucket re-reads only the original request's named
// bucket and compares its incarnation and full profile with the direct insert
// response. It never turns a matching later resource into creation evidence.
// This is readback only; controller custody and fresh IAM admission are separate.
func (c *ReadClient) verifySubmittedAuditBucket(ctx context.Context, s auditBucketSubmission) ([]byte, time.Time, error) {
	fail := func() ([]byte, time.Time, error) { return nil, time.Time{}, errAuditBucketInsert }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !s.valid() {
		return fail()
	}
	return c.verifyAuditBucketReadback(ctx, s, s.receivedAt.Add(c.evidenceTTL))
}

// The original insert verifier uses receipt time as its fixed deadline. The
// custody-bound reader may re-observe historical creation under a still-current
// approval; it supplies a new bounded read deadline, never a new creation time.
func (c *ReadClient) verifyAuditBucketReadback(ctx context.Context, s auditBucketSubmission, until time.Time) ([]byte, time.Time, error) {
	fail := func() ([]byte, time.Time, error) { return nil, time.Time{}, errAuditBucketInsert }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !s.valid() || !iamValidUTC(until) {
		return fail()
	}
	started := c.clock().UTC()
	if until.After(started.Add(c.evidenceTTL)) {
		return fail()
	}
	if started.Before(s.receivedAt) || !started.Before(until) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	fresh := func() bool {
		at := c.clock().UTC()
		ok := ctx.Err() == nil && !at.Before(previous) && at.Before(until)
		previous = at
		return ok
	}
	profile, request, err := auditBucketSubmissionRequest(s.target)
	if err != nil {
		return fail()
	}
	common, _, err := c.readIdentity(ctx, commandContext{account: s.target.Account, project: s.target.Project})
	if err != nil || common.projectNumber != s.projectNumber || !fresh() {
		return fail()
	}
	observations := make([][]byte, 0, 2)
	for i := 0; i < 2; i++ {
		raw, err := c.run(ctx, "CreatedAuditBucketV1", globalArguments(common, "storage", "buckets", "describe", "gs://"+profile.Name, "--raw", "--format="+strings.TrimSuffix(backupBucketProjection, ")")+",labels)"))
		if err != nil || !fresh() {
			return fail()
		}
		hash, err := compareReviewedInitialBucket(raw, profile, s.original, request, s.projectNumber, previous, "0")
		if err != nil || hash != s.settingsSHA256 {
			return fail()
		}
		observations = append(observations, raw)
	}
	identity, _, err := c.readIdentity(ctx, common)
	if err != nil || identity != common || !fresh() {
		return fail()
	}
	result, err := json.Marshal(auditBucketCreationVerification{"AuditBucketCreationVerificationV1", s.target, s.projectNumber, s.settingsSHA256, s.dispatchedAt, s.receivedAt, started, until, s.response, observations})
	if err != nil || !fresh() {
		return fail()
	}
	return result, until, nil
}
