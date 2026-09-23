// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errDeploymentPolicy = errors.New("deployment stored policy unavailable or mismatched")

// Matching current records are one admission prerequisite, not spending or
// mutation authority. Original creation custody and AP-2 provenance remain
// requirements of the complete production gate; saved JSON cannot mint this value.
type deploymentPolicyObservation struct {
	scope                  control.DeploymentOwnershipScope
	original               control.BucketDescriptor
	observedAt, validUntil time.Time
	document               []byte
}

func (v deploymentPolicyObservation) freshFor(a control.DeploymentApproval, original control.BucketDescriptor, at time.Time) bool {
	return a.ValidAt(at) && v.scope == a.Scope() && v.original == original && len(v.document) > 0 && !at.Before(v.observedAt) && at.Before(v.validUntil)
}

type deploymentPolicyRecord struct {
	Name          string
	Descriptor    control.ObjectDescriptor
	Content       []byte
	Before, After json.RawMessage
}

func (c *ReadClient) observeDeploymentPolicy(ctx context.Context, runtime sdkRuntime, a control.DeploymentApproval, access deploymentControlAccess) (deploymentPolicyObservation, error) {
	fail := func() (deploymentPolicyObservation, error) { return deploymentPolicyObservation{}, errDeploymentPolicy }
	if c == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) {
		return fail()
	}
	started := c.clock().UTC()
	if !access.freshFor(a, access.original, started) {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	if access.validUntil.Before(until) {
		until = access.validUntil
	}
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	fresh := func() bool {
		at := c.clock().UTC()
		ok := ctx.Err() == nil && !at.Before(previous) && at.Before(until) && access.freshFor(a, access.original, at)
		previous = at
		return ok
	}
	profile, _, err := deploymentControlTarget(a, access.original, started)
	if err != nil {
		return fail()
	}
	plan, err := provision.Parse(a.PlanJSON())
	if err != nil {
		return fail()
	}
	creation, err := plan.ControlBucketRequest(started)
	if err != nil {
		return fail()
	}
	var admission struct{ BucketSettingsSHA256 string }
	if json.Unmarshal(access.document, &admission) != nil || !storageSHA256Pattern.MatchString(admission.BucketSettingsSHA256) {
		return fail()
	}
	common, _, err := c.readIdentity(ctx, commandContext{account: a.Scope().Account, project: a.Scope().Project})
	if err != nil || !fresh() || common.projectNumber != access.projectNumber {
		return fail()
	}
	readBucket := func() ([]byte, error) {
		raw, err := c.run(ctx, "DeploymentPolicyBucketV1", globalArguments(common, "storage", "buckets", "describe", "gs://"+profile.Name, "--raw", "--format="+strings.TrimSuffix(backupBucketProjection, ")")+",labels)"))
		if err != nil || !fresh() {
			return nil, errDeploymentPolicy
		}
		hash, err := compareDeploymentControlBucket(raw, profile, access.original, creation, common.projectNumber, previous)
		if err != nil || hash != admission.BucketSettingsSHA256 {
			return nil, errDeploymentPolicy
		}
		return raw, nil
	}
	bucketBefore, err := readBucket()
	if err != nil {
		return fail()
	}
	policyName, err := control.ApprovedPolicyObjectName(a.Scope().Environment)
	if err != nil {
		return fail()
	}
	ceilingName, err := control.CostCeilingObjectName(a.Scope().Environment)
	if err != nil {
		return fail()
	}
	names := []string{policyName.String(), ceilingName.String()}
	records := make([]deploymentPolicyRecord, len(names))
	// Observe both generations before reading either body. Recheck both after
	// all media reads to refuse changes across the policy/cost pair.
	for i, name := range names {
		target := sdkRecordReadTarget{Account: common.account, Project: common.project, Bucket: profile.Name, Object: name, Mode: "get"}
		before, descriptor, exists, err := c.readDeploymentLockMetadata(ctx, runtime, target)
		if err != nil || !fresh() || !exists || descriptor.TimeCreated.Before(access.original.TimeCreated) || descriptor.TimeCreated.After(previous) {
			return fail()
		}
		records[i] = deploymentPolicyRecord{Name: name, Descriptor: descriptor, Before: before}
	}
	for i := range records {
		r := &records[i]
		pinned := objectURL(profile.Name, r.Name) + "#" + strconv.FormatUint(uint64(r.Descriptor.Generation), 10)
		content, err := c.run(ctx, "DeploymentPolicyMediaV1", globalArguments(common, "storage", "cat", pinned))
		if err != nil || !fresh() || !r.Descriptor.MatchesContent(content) {
			return fail()
		}
		r.Content = bytes.Clone(content)
	}
	if control.CheckDeploymentPolicyRecords(a, records[0].Content, records[1].Content, previous) != nil {
		return fail()
	}
	for i := range records {
		r := &records[i]
		target := sdkRecordReadTarget{Account: common.account, Project: common.project, Bucket: profile.Name, Object: r.Name, Mode: "get"}
		after, descriptor, exists, err := c.readDeploymentLockMetadata(ctx, runtime, target)
		if err != nil || !fresh() || !exists || descriptor != r.Descriptor {
			return fail()
		}
		r.After = after
	}
	bucketAfter, err := readBucket()
	if err != nil {
		return fail()
	}
	final, _, err := c.readIdentity(ctx, common)
	if err != nil || final != common || !fresh() {
		return fail()
	}
	raw, err := json.Marshal(struct {
		Schema                    string
		Scope                     control.DeploymentOwnershipScope
		Original                  control.BucketDescriptor
		Records                   []deploymentPolicyRecord
		BucketBefore, BucketAfter json.RawMessage
		ObservedAt, ValidUntil    time.Time
	}{"DeploymentStoredPolicyV1", a.Scope(), access.original, records, bucketBefore, bucketAfter, started, until})
	if err != nil || !fresh() {
		return fail()
	}
	return deploymentPolicyObservation{a.Scope(), access.original, started, until, raw}, nil
}
