// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

type controlBucketCreationVerification struct {
	Schema                                           string
	Target                                           sdkControlBucketInsertTarget
	ProjectNumber, SettingsSHA256                    string
	DispatchedAt, ReceivedAt, ObservedAt, ValidUntil time.Time
	OriginalResponse                                 []byte
	Observations                                     [][]byte
}

// verifySubmittedControlBucket re-reads only the original request's named
// bucket and compares its incarnation and full profile with the direct insert
// response. It never turns a matching later resource into creation evidence.
// This is readback only; controller custody and fresh IAM admission are separate.
func (c *ReadClient) verifySubmittedControlBucket(ctx context.Context, s controlBucketSubmission) ([]byte, time.Time, error) {
	fail := func() ([]byte, time.Time, error) { return nil, time.Time{}, errControlBucketInsert }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !s.valid() {
		return fail()
	}
	started := c.clock().UTC()
	until := s.receivedAt.Add(c.evidenceTTL)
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
	profile, request, err := controlBucketSubmissionRequest(s.target)
	if err != nil {
		return fail()
	}
	common, _, err := c.readIdentity(ctx, commandContext{account: s.target.Account, project: s.target.Project})
	if err != nil || common.projectNumber != s.projectNumber || !fresh() {
		return fail()
	}
	observations := make([][]byte, 0, 2)
	for i := 0; i < 2; i++ {
		raw, err := c.run(ctx, "CreatedControlBucketV1", globalArguments(common, "storage", "buckets", "describe", "gs://"+profile.Name, "--raw", "--format="+strings.TrimSuffix(backupBucketProjection, ")")+",labels)"))
		if err != nil || !fresh() {
			return fail()
		}
		hash, err := compareDeploymentControlBucket(raw, profile, s.original, request, s.projectNumber, previous)
		if err != nil || hash != s.settingsSHA256 {
			return fail()
		}
		observations = append(observations, raw)
	}
	identity, _, err := c.readIdentity(ctx, common)
	if err != nil || identity != common || !fresh() {
		return fail()
	}
	result, err := json.Marshal(controlBucketCreationVerification{"ControlBucketCreationVerificationV1", s.target, s.projectNumber, s.settingsSHA256, s.dispatchedAt, s.receivedAt, started, until, s.response, observations})
	if err != nil || !fresh() {
		return fail()
	}
	return result, until, nil
}
