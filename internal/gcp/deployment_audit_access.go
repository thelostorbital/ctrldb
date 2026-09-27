// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Current access to the original, unlocked audit bucket. This is neither an
// elected owner nor a retention/lease proof. Trusted administrators must preserve
// the guard during the operation; repeated reads cannot exclude changes between
// checks. Spending, cleanup, durable intent and conditional insertion remain
// separate requirements. No saved document reconstructs this observation.
type deploymentAuditOwnerAccess struct {
	scope                                             control.DeploymentOwnershipScope
	original                                          control.BucketDescriptor
	projectNumber, object, contentSHA256, guardSHA256 string
	observedAt, validUntil                            time.Time
	document                                          []byte
	guard                                             deploymentDeletionGuardRequest
}

func (v deploymentAuditOwnerAccess) JSON() []byte { return bytes.Clone(v.document) }
func (v deploymentAuditOwnerAccess) freshFor(a control.DeploymentApproval, original control.BucketDescriptor, object string, content []byte, guard deploymentDeletionGuardRequest, at time.Time) bool {
	raw, err := parseDeploymentDeletionGuard(guard.Original, guard, at)
	return err == nil && a.ValidAt(at) && v.scope == a.Scope() && v.original == original && v.object == object && v.contentSHA256 == backupHash(content) && guard.Account == v.scope.Account && guard.Project == v.scope.Project && guard.ProjectNumber == v.projectNumber && v.guardSHA256 != "" && v.guardSHA256 == backupHash(raw) && len(v.document) > 0 && !at.Before(v.observedAt) && at.Before(v.validUntil)
}

func auditOwnerAccessTarget(a control.DeploymentApproval, s auditBucketSubmission, object string, at time.Time) (provision.BucketStorageProfile, []backupAccessProbe, error) {
	fail := func() (provision.BucketStorageProfile, []backupAccessProbe, error) {
		return provision.BucketStorageProfile{}, nil, errDeploymentAuditOwnerInsert
	}
	_, target, err := auditCreationTarget(a, at)
	if err != nil || !s.valid() || s.receivedAt.After(at) || target.Account != s.target.Account || target.Project != s.target.Project || !bytes.Equal(target.Body, s.target.Body) || object != "operations/"+a.Scope().Environment+"/"+a.Scope().OperationID+"/deployment/owner.json" {
		return fail()
	}
	profile, _, err := auditBucketSubmissionRequest(target)
	if err != nil {
		return fail()
	}
	bucket := "projects/_/buckets/" + profile.Name
	var probes []backupAccessProbe
	add := func(permission, resource, kind string) {
		probes = append(probes, backupAccessProbe{Probe: IAMProbe{StepID: "deployment-audit-owner", Principal: a.Scope().Account, Permission: permission, FullResourceName: "//storage.googleapis.com/" + bucket, ResourceName: resource, ResourceType: "storage.googleapis.com/" + kind, ResourceService: "storage.googleapis.com"}, Expectation: backupAccessGranted})
	}
	add("storage.buckets.get", bucket, "Bucket")
	// A generation-zero owner insertion must never request overwrite authority.
	for _, permission := range []string{"storage.objects.get", "storage.objects.create"} {
		add(permission, bucket+"/objects/"+object, "Object")
	}
	return profile, probes, nil
}

// The production caller supplies opaque in-process creation custody and the
// prepared owner bytes. Missing or substituted input fails before provider I/O.
func (c *ReadClient) observeCreatedAuditOwnerAccess(ctx context.Context, a control.DeploymentApproval, creation control.DeploymentAuditBucketCreationEvidence, content []byte, guard deploymentDeletionGuardRequest) (deploymentAuditOwnerAccess, error) {
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return deploymentAuditOwnerAccess{}, errDeploymentAuditOwnerInsert
	}
	started := c.clock().UTC()
	content = bytes.Clone(content)
	name, err := creation.ValidateOwnerIntent(a, content, started)
	if err != nil {
		return deploymentAuditOwnerAccess{}, errDeploymentAuditOwnerInsert
	}
	submission, err := auditSubmissionFromCreation(creation.JSON(), a, started)
	if err != nil {
		return deploymentAuditOwnerAccess{}, errDeploymentAuditOwnerInsert
	}
	return c.observeDeploymentAuditOwnerAccess(ctx, a, submission, name.String(), content, guard, started)
}

// The lower reader verifies provider state only; a parsed submission is not
// original controller custody. Only the wrapper above admits production input.
func (c *ReadClient) observeDeploymentAuditOwnerAccess(ctx context.Context, a control.DeploymentApproval, s auditBucketSubmission, object string, content []byte, guard deploymentDeletionGuardRequest, started time.Time) (deploymentAuditOwnerAccess, error) {
	fail := func() (deploymentAuditOwnerAccess, error) {
		return deploymentAuditOwnerAccess{}, errDeploymentAuditOwnerInsert
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || len(content) == 0 || len(content) > 128<<10 {
		return fail()
	}
	if !iamValidUTC(started) {
		return fail()
	}
	profile, probes, err := auditOwnerAccessTarget(a, s, object, started)
	if err != nil {
		return fail()
	}
	guard.Original = bytes.Clone(guard.Original)
	content = bytes.Clone(content)
	policy, err := parseDeploymentDeletionGuard(guard.Original, guard, started)
	if err != nil || guard.Account != a.Scope().Account || guard.Project != a.Scope().Project || guard.ProjectNumber != s.projectNumber {
		return fail()
	}
	probes = append(probes, deploymentControlDeletionProbes(guard, s.original)...)
	until := started.Add(c.evidenceTTL)
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	now := c.clock().UTC()
	if now.Before(started) || !now.Before(until) || !a.ValidAt(now) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(now))
	defer cancel()
	previous := now
	fresh := func() bool {
		at := c.clock().UTC()
		ok := ctx.Err() == nil && !at.Before(previous) && at.Before(until) && a.ValidAt(at)
		previous = at
		return ok
	}
	if !fresh() {
		return fail()
	}
	runtime, err := discoverSDKRuntime(ctx, c.boundary, c.identitySnapshotRequest())
	if err != nil || !fresh() {
		return fail()
	}
	readIdentity := func(common commandContext) (commandContext, error) {
		identity, current, err := c.readSDKGuardedIdentity(ctx, runtime, common, guard)
		if err != nil || !bytes.Equal(current, policy) {
			return commandContext{}, errDeploymentAuditOwnerInsert
		}
		return identity, nil
	}
	common, err := readIdentity(commandContext{account: a.Scope().Account, project: a.Scope().Project, projectNumber: s.projectNumber})
	if err != nil || common.projectNumber != s.projectNumber || !fresh() {
		return fail()
	}
	readBucket := func() ([]byte, error) {
		raw, err := c.run(ctx, "DeploymentAuditOwnerBucketV1", globalArguments(common, "storage", "buckets", "describe", "gs://"+profile.Name, "--raw", "--format="+strings.TrimSuffix(backupBucketProjection, ")")+",labels)"))
		if err != nil || !fresh() {
			return nil, errDeploymentAuditOwnerInsert
		}
		hash, err := compareReviewedInitialBucket(raw, profile, s.original, s.target.Body, s.projectNumber, previous, "0")
		if err != nil || hash != s.settingsSHA256 {
			return nil, errDeploymentAuditOwnerInsert
		}
		return bytes.Clone(raw), nil
	}
	before, err := readBucket()
	if err != nil {
		return fail()
	}
	reader := backupAccessReader{client: c, common: common, runtime: runtime, request: c.identitySnapshotRequest()}
	decisions, err := reader.readDecisions(ctx, probes)
	if err != nil || !fresh() {
		return fail()
	}
	after, err := readBucket()
	if err != nil {
		return fail()
	}
	identity, err := readIdentity(common)
	if err != nil || identity != common || !fresh() {
		return fail()
	}
	type row struct {
		Probe    backupAccessProbe
		Decision backupAccessDecision
	}
	rows := make([]row, len(probes))
	for i, p := range probes {
		rows[i] = row{p, decisions[i]}
	}
	document, err := json.Marshal(struct {
		Schema                                               string
		Scope                                                control.DeploymentOwnershipScope
		Original                                             control.BucketDescriptor
		ProjectNumber, Object, ContentSHA256, SettingsSHA256 string
		Guard                                                json.RawMessage
		Observations                                         [][]byte
		Rows                                                 []row
		ObservedAt, ValidUntil                               time.Time
	}{"DeploymentAuditOwnerAccessV1", a.Scope(), s.original, s.projectNumber, object, backupHash(content), s.settingsSHA256, policy, [][]byte{before, after}, rows, started, until})
	if err != nil || !fresh() {
		return fail()
	}
	guard.Original = bytes.Clone(policy)
	return deploymentAuditOwnerAccess{scope: a.Scope(), original: s.original, projectNumber: s.projectNumber, object: object, contentSHA256: backupHash(content), guardSHA256: backupHash(policy), observedAt: started, validUntil: until, document: document, guard: guard}, nil
}
