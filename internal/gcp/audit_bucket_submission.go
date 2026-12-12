// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// A submission binds only the direct insertion response and original request.
// The controller must retain those bytes durably even when parsing fails. A
// later describe/list result must never be substituted as creation evidence.
// Parsing does not prove custody, acquire ownership, or authorize cleanup.
type auditBucketSubmission struct {
	target                   sdkAuditBucketInsertTarget
	projectNumber            string
	original                 control.BucketDescriptor
	settingsSHA256           string
	dispatchedAt, receivedAt time.Time
	response                 []byte
}

func auditBucketSubmissionRequest(target sdkAuditBucketInsertTarget) (provision.BucketStorageProfile, json.RawMessage, error) {
	if !target.valid() {
		return provision.BucketStorageProfile{}, nil, errAuditBucketInsert
	}
	var body provisionedControlBucketBody
	if json.Unmarshal(target.Body, &body) != nil {
		return provision.BucketStorageProfile{}, nil, errAuditBucketInsert
	}
	return provision.BucketStorageProfile{ResourceID: "audit", Name: body.Name, Project: target.Project, Location: body.Location, LocationType: "region", DefaultStorageClass: "STANDARD"}, bytes.Clone(target.Body), nil
}

func parseAuditBucketSubmission(raw []byte, target sdkAuditBucketInsertTarget, projectNumber string, dispatchedAt, receivedAt time.Time) (auditBucketSubmission, error) {
	fail := func() (auditBucketSubmission, error) { return auditBucketSubmission{}, errAuditBucketInsert }
	if !iamValidUTC(dispatchedAt) || !iamValidUTC(receivedAt) || receivedAt.Before(dispatchedAt) || receivedAt.Sub(dispatchedAt) > sdkCallTimeout || len(raw) == 0 || len(raw) > 64<<10 {
		return fail()
	}
	profile, request, err := auditBucketSubmissionRequest(target)
	if err != nil {
		return fail()
	}
	// Strict full-profile decoding is done by compareReviewedInitialBucket.
	// These fields identify the original incarnation before that comparison.
	var identity struct {
		Generation, Metageneration json.Number
		TimeCreated                string
	}
	if json.Unmarshal(raw, &identity) != nil {
		return fail()
	}
	generation, err := strconv.ParseInt(string(identity.Generation), 10, 64)
	meta, metaErr := strconv.ParseInt(string(identity.Metageneration), 10, 64)
	created, createdErr := time.Parse(time.RFC3339Nano, identity.TimeCreated)
	if err != nil || metaErr != nil || generation <= 0 || meta <= 0 || createdErr != nil || created.Before(dispatchedAt) || created.After(receivedAt) {
		return fail()
	}
	original := control.BucketDescriptor{Identity: control.BucketIdentity{Name: profile.Name, Project: profile.Project, Location: profile.Location}, Generation: generation, Metageneration: meta, TimeCreated: created.UTC()}
	hash, err := compareReviewedInitialBucket(raw, profile, original, request, projectNumber, receivedAt, "0")
	if err != nil {
		return fail()
	}
	target.Body = bytes.Clone(target.Body)
	return auditBucketSubmission{target, projectNumber, original, hash, dispatchedAt, receivedAt, bytes.Clone(raw)}, nil
}

func (s auditBucketSubmission) valid() bool {
	parsed, err := parseAuditBucketSubmission(s.response, s.target, s.projectNumber, s.dispatchedAt, s.receivedAt)
	return err == nil && parsed.original == s.original && parsed.settingsSHA256 == s.settingsSHA256
}
