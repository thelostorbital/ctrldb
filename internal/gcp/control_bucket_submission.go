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
type controlBucketSubmission struct {
	target                   sdkControlBucketInsertTarget
	projectNumber            string
	original                 control.BucketDescriptor
	settingsSHA256           string
	dispatchedAt, receivedAt time.Time
	response                 []byte
}

func controlBucketSubmissionRequest(target sdkControlBucketInsertTarget) (provision.BucketStorageProfile, provision.ControlBucketCreationRequest, error) {
	if !target.valid() {
		return provision.BucketStorageProfile{}, provision.ControlBucketCreationRequest{}, errControlBucketInsert
	}
	var body provisionedControlBucketBody
	if json.Unmarshal(target.Body, &body) != nil {
		return provision.BucketStorageProfile{}, provision.ControlBucketCreationRequest{}, errControlBucketInsert
	}
	return provision.BucketStorageProfile{ResourceID: "control", Name: body.Name, Project: target.Project, Location: body.Location, LocationType: "region", DefaultStorageClass: "STANDARD"}, provision.ControlBucketCreationRequest{ResourceID: "control", Project: target.Project, Location: body.Location, Body: bytes.Clone(target.Body)}, nil
}

func parseControlBucketSubmission(raw []byte, target sdkControlBucketInsertTarget, projectNumber string, dispatchedAt, receivedAt time.Time) (controlBucketSubmission, error) {
	fail := func() (controlBucketSubmission, error) { return controlBucketSubmission{}, errControlBucketInsert }
	if !iamValidUTC(dispatchedAt) || !iamValidUTC(receivedAt) || receivedAt.Before(dispatchedAt) || receivedAt.Sub(dispatchedAt) > 30*time.Second || len(raw) == 0 || len(raw) > 64<<10 {
		return fail()
	}
	profile, request, err := controlBucketSubmissionRequest(target)
	if err != nil {
		return fail()
	}
	// Strict full-profile decoding is done by compareDeploymentControlBucket.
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
	hash, err := compareDeploymentControlBucket(raw, profile, original, request, projectNumber, receivedAt)
	if err != nil {
		return fail()
	}
	target.Body = bytes.Clone(target.Body)
	return controlBucketSubmission{target, projectNumber, original, hash, dispatchedAt, receivedAt, bytes.Clone(raw)}, nil
}

func (s controlBucketSubmission) valid() bool {
	parsed, err := parseControlBucketSubmission(s.response, s.target, s.projectNumber, s.dispatchedAt, s.receivedAt)
	return err == nil && parsed.original == s.original && parsed.settingsSHA256 == s.settingsSHA256
}
