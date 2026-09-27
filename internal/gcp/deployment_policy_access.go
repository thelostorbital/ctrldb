// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"strings"
	"time"
)

// Initial policy permissions are separate from lock permissions: a conditional
// grant on locks/ does not grant any access to policy/. This observation is not
// proof of ownership, approved spending, or replacement protection.
type deploymentPolicyAccess struct {
	scope                  control.DeploymentOwnershipScope
	original               control.BucketDescriptor
	projectNumber          string
	observedAt, validUntil time.Time
	document               []byte
}

func (v deploymentPolicyAccess) JSON() []byte { return bytes.Clone(v.document) }
func (v deploymentPolicyAccess) freshFor(a control.DeploymentApproval, original control.BucketDescriptor, at time.Time) bool {
	return a.ValidAt(at) && v.scope == a.Scope() && v.original == original && len(v.document) > 0 && !at.Before(v.observedAt) && at.Before(v.validUntil)
}

func deploymentPolicyAccessTarget(a control.DeploymentApproval, original control.BucketDescriptor, at time.Time) (provision.BucketStorageProfile, []backupAccessProbe, error) {
	profile, lockProbes, err := deploymentControlTarget(a, original, at)
	if err != nil {
		return provision.BucketStorageProfile{}, nil, err
	}
	policy, err := control.ApprovedPolicyObjectName(a.Scope().Environment)
	if err != nil {
		return provision.BucketStorageProfile{}, nil, err
	}
	ceiling, err := control.CostCeilingObjectName(a.Scope().Environment)
	if err != nil {
		return provision.BucketStorageProfile{}, nil, err
	}
	bucket := "projects/_/buckets/" + profile.Name
	bucketProbe := lockProbes[0]
	bucketProbe.Probe.StepID = "deployment-policy-seeds"
	probes := []backupAccessProbe{bucketProbe}
	// Initial seeds are create-only. No overwrite/delete or prefix-wide grant is
	// required; condition evaluation must use each precise object resource name.
	for _, name := range []control.ControlObjectName{policy, ceiling} {
		for _, permission := range []string{"storage.objects.get", "storage.objects.create"} {
			probes = append(probes, backupAccessProbe{Probe: IAMProbe{StepID: "deployment-policy-seeds", Principal: a.Scope().Account, Permission: permission, FullResourceName: "//storage.googleapis.com/" + bucket, ResourceName: bucket + "/objects/" + name.String(), ResourceType: "storage.googleapis.com/Object", ResourceService: "storage.googleapis.com"}, Expectation: backupAccessGranted})
		}
	}
	return profile, probes, nil
}

// observeDeploymentPolicyAccess brackets the exact initial-policy permission
// matrix with unchanged original bucket metadata and authenticated identity.
// Uniform access is required because Troubleshooter does not evaluate ACLs.
// https://docs.cloud.google.com/policy-intelligence/docs/troubleshoot-access
func (c *ReadClient) observeDeploymentPolicyAccess(ctx context.Context, a control.DeploymentApproval, original control.BucketDescriptor) (deploymentPolicyAccess, error) {
	fail := func() (deploymentPolicyAccess, error) {
		return deploymentPolicyAccess{}, storageError(StorageFailureIdentity, "deployment policy seed access")
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	profile, probes, err := deploymentPolicyAccessTarget(a, original, started)
	if err != nil {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	fresh := func() bool {
		at := c.clock().UTC()
		ok := ctx.Err() == nil && !at.Before(previous) && at.Before(until) && a.ValidAt(at)
		previous = at
		return ok
	}
	runtime, err := discoverSDKRuntime(ctx, c.boundary, c.identitySnapshotRequest())
	if err != nil || !fresh() {
		return fail()
	}
	common, _, err := c.readSDKIdentity(ctx, runtime, commandContext{account: a.Scope().Account, project: profile.Project})
	if err != nil || !fresh() {
		return fail()
	}
	plan, err := provision.Parse(a.PlanJSON())
	if err != nil {
		return fail()
	}
	creation, err := plan.ControlBucketRequest(previous)
	if err != nil {
		return fail()
	}
	readBucket := func() (string, error) {
		raw, err := c.run(ctx, "DeploymentControlBucketV1", globalArguments(common, "storage", "buckets", "describe", "gs://"+profile.Name, "--raw", "--format="+strings.TrimSuffix(backupBucketProjection, ")")+",labels)"))
		if err != nil || !fresh() {
			return "", storageError(StorageFailureIdentity, "deployment control bucket read")
		}
		return compareDeploymentControlBucket(raw, profile, original, creation, common.projectNumber, previous)
	}
	before, err := readBucket()
	if err != nil {
		return fail()
	}
	access := backupAccessReader{client: c, common: common, runtime: runtime, request: c.identitySnapshotRequest()}
	type row struct {
		Probe    IAMProbe
		Decision backupAccessDecision
	}
	rows := make([]row, 0, len(probes))
	decisions, err := access.readDecisions(ctx, probes)
	if err != nil || !fresh() {
		return fail()
	}
	for i, probe := range probes {
		rows = append(rows, row{probe.Probe, decisions[i]})
	}
	after, err := readBucket()
	if err != nil || before != after {
		return fail()
	}
	identity, _, err := c.readSDKIdentity(ctx, runtime, common)
	if err != nil || identity != common || !fresh() {
		return fail()
	}
	raw, err := json.Marshal(struct {
		Schema                              string
		Scope                               control.DeploymentOwnershipScope
		Original                            control.BucketDescriptor
		ProjectNumber, BucketSettingsSHA256 string
		ObservedAt, ValidUntil              time.Time
		Rows                                []row
	}{"DeploymentPolicySeedAccessV1", a.Scope(), original, common.projectNumber, before, started, until, rows})
	if err != nil || !fresh() {
		return fail()
	}
	return deploymentPolicyAccess{a.Scope(), original, common.projectNumber, started, until, raw}, nil
}
