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
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// This private observation is one admission prerequisite, not acquisition
// authority. The caller must separately prove custody of the original creation
// receipt and all deployment/cleanup prerequisites before writing any record.
type deploymentControlAccess struct {
	scope                  control.DeploymentOwnershipScope
	original               control.BucketDescriptor
	projectNumber          string
	observedAt, validUntil time.Time
	document               []byte
	guardSHA256            string
	guard                  deploymentDeletionGuardRequest
	rotationHistory        *originalApplicationRotationHistory
}

func (v deploymentControlAccess) JSON() []byte { return bytes.Clone(v.document) }
func (v deploymentControlAccess) freshFor(a control.DeploymentApproval, original control.BucketDescriptor, at time.Time) bool {
	if a.WorkflowID() == domain.ApplicationRotationWorkflowID && v.rotationHistory == nil {
		return false
	}
	return a.ValidAt(at) && v.scope == a.Scope() && v.original == original && len(v.document) > 0 && !at.Before(v.observedAt) && at.Before(v.validUntil) && (v.rotationHistory == nil || v.rotationHistory.matches(a, at))
}

func deploymentControlTarget(a control.DeploymentApproval, original control.BucketDescriptor, at time.Time) (provision.BucketStorageProfile, []backupAccessProbe, error) {
	return deploymentControlTargetForOriginalRotation(a, original, at, nil)
}

func deploymentControlTargetForOriginalRotation(a control.DeploymentApproval, original control.BucketDescriptor, at time.Time, history *originalApplicationRotationHistory) (provision.BucketStorageProfile, []backupAccessProbe, error) {
	fail := func() (provision.BucketStorageProfile, []backupAccessProbe, error) {
		return provision.BucketStorageProfile{}, nil, storageError(StorageFailureIdentity, "deployment control admission")
	}
	if !a.ValidAt(at) || original.Generation <= 0 || !validStorageProviderTime(original.TimeCreated) || original.TimeCreated.After(at) {
		return fail()
	}
	plan, when, err := controlPlanForOriginalRotation(a, history, at)
	if err != nil {
		return fail()
	}
	creation, err := plan.ControlBucketRequest(when(at))
	if err != nil || creation.ResourceID != "control" || creation.Project != original.Identity.Project || creation.Location != original.Identity.Location {
		return fail()
	}
	var createdName struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(creation.Body, &createdName) != nil || createdName.Name != original.Identity.Name {
		return fail()
	}
	profiles, err := plan.StorageProfiles(when(at))
	if err != nil {
		return fail()
	}
	var profile provision.BucketStorageProfile
	for _, p := range profiles {
		if p.ResourceID == "control" {
			if profile.Name != "" {
				return fail()
			}
			profile = p
		}
	}
	if profile.Name == "" || profile.Project != a.Scope().Project || profile.LocationType != "region" || profile.DefaultStorageClass != "STANDARD" || profile.HierarchicalNamespace || profile.Autoclass || original.Identity != (control.BucketIdentity{Name: profile.Name, Project: profile.Project, Location: profile.Location}) {
		return fail()
	}
	name, err := control.LockObjectName(a.Scope().Environment)
	if err != nil {
		return fail()
	}
	bucket := "projects/_/buckets/" + profile.Name
	var probes []backupAccessProbe
	add := func(permission, resource, kind string) {
		probes = append(probes, backupAccessProbe{Probe: IAMProbe{StepID: "deployment-ownership", Principal: a.Scope().Account, Permission: permission, FullResourceName: "//storage.googleapis.com/" + bucket, ResourceName: resource, ResourceType: "storage.googleapis.com/" + kind, ResourceService: "storage.googleapis.com"}, Expectation: backupAccessGranted})
	}
	add("storage.buckets.get", bucket, "Bucket")
	// Replacing a generation requires create AND delete; checking create alone
	// cannot prove that heartbeats will work. Deletion is separately checked by
	// Storage on the exact lock object; no object deletion is performed.
	// https://docs.cloud.google.com/storage/docs/json_api/v1/objects/insert
	for _, permission := range []string{"storage.objects.get", "storage.objects.create"} {
		add(permission, bucket+"/objects/"+name.String(), "Object")
	}
	return profile, probes, nil
}

// controlPlan selects the reviewed deployment's original control-bucket plan.
// Provisioning uses its current plan; supported post-release workflows use
// their sealed original apply plan only at its historical approval instant.
// This derives resource shapes and never renews provisioning authority.
func controlPlan(a control.DeploymentApproval) (provision.Plan, func(time.Time) time.Time, error) {
	if plan, err := a.ReviewedPlan(); err == nil {
		return plan, func(at time.Time) time.Time { return at }, nil
	}
	binding, err := releasedOperationBinding(a)
	if err != nil {
		return provision.Plan{}, nil, err
	}
	plan, err := provision.Parse(binding.ApplyPlan)
	if err != nil {
		return provision.Plan{}, nil, err
	}
	reviewed, err := plan.Review(binding.ApplyApprovedAt)
	if err != nil || reviewed.Validity != "current" {
		return provision.Plan{}, nil, errReleasedDeploymentStorage
	}
	return plan, func(time.Time) time.Time { return binding.ApplyApprovedAt }, nil
}

// Compare raw bucket metadata, including the authoritative owning project.
// A matching name or settings alone never establishes original incarnation.
func compareDeploymentControlBucket(raw []byte, profile provision.BucketStorageProfile, original control.BucketDescriptor, request provision.ControlBucketCreationRequest, projectNumber string, at time.Time) (string, error) {
	return compareReviewedInitialBucket(raw, profile, original, request.Body, projectNumber, at, "2592000")
}

// The initial audit/control profiles differ only in their reviewed soft-delete
// period. An absent policy is not silently interpreted as a disabled one.
func compareReviewedInitialBucket(raw []byte, profile provision.BucketStorageProfile, original control.BucketDescriptor, requestBody json.RawMessage, projectNumber string, at time.Time, softDeleteSeconds string) (string, error) {
	fail := func() (string, error) { return "", storageError(StorageFailureIdentity, "deployment control bucket") }
	var w struct {
		backupBucketWire
		Labels map[string]string `json:"labels"`
	}
	var wanted struct {
		Labels map[string]string `json:"labels"`
	}
	if (softDeleteSeconds != "0" && softDeleteSeconds != "2592000") || len(raw) > 64<<10 || !iamUniqueIDPattern.MatchString(projectNumber) || decodeNetworkProviderJSON(raw, &w) != nil || json.Unmarshal(requestBody, &wanted) != nil {
		return fail()
	}
	var metadata map[string]json.RawMessage
	if json.Unmarshal(raw, &metadata) != nil {
		return fail()
	}
	delete(metadata, "labels")
	base, err := json.Marshal(metadata)
	observedLabels, observedErr := json.Marshal(w.Labels)
	wantedLabels, wantedErr := json.Marshal(wanted.Labels)
	if err != nil || observedErr != nil || wantedErr != nil || len(wanted.Labels) == 0 || !bytes.Equal(observedLabels, wantedLabels) || !backupBucketExactKeys(base) {
		return fail()
	}
	gen, err := strconv.ParseInt(string(w.Generation), 10, 64)
	meta, metaErr := strconv.ParseInt(string(w.Metageneration), 10, 64)
	created, createdErr := time.Parse(time.RFC3339Nano, w.TimeCreated)
	updated, updatedErr := time.Parse(time.RFC3339Nano, w.Updated)
	if err != nil || metaErr != nil || meta <= 0 || strconv.FormatInt(meta, 10) != string(w.Metageneration) || strconv.FormatInt(gen, 10) != string(w.Generation) || gen != original.Generation || createdErr != nil || !created.Equal(original.TimeCreated) || updatedErr != nil || updated.Before(created) || updated.After(at) || w.Name != profile.Name || string(w.ProjectNumber) != projectNumber || strings.ToLower(w.Location) != profile.Location || w.LocationType != "region" || w.StorageClass != "STANDARD" || !iamEtagPattern.MatchString(w.Etag) {
		return fail()
	}
	if !w.IAM.Uniform.Enabled || w.IAM.PublicAccessPrevention != "enforced" || (w.IAM.LegacyUniform != nil && *w.IAM.LegacyUniform != w.IAM.Uniform) || !w.Versioning.Enabled || w.DefaultHold || w.Hierarchical.Enabled || w.Autoclass.Enabled || w.Billing.RequesterPays || w.SoftDeleteTime != "" || w.HardDeleteTime != "" || w.Retention.Locked || (w.Retention.Period != "" && w.Retention.Period != "0") || len(w.Lifecycle.Rules) != 0 || string(w.SoftDelete.Seconds) != softDeleteSeconds {
		return fail()
	}
	if w.SoftDelete.EffectiveTime != "" {
		effective, err := time.Parse(time.RFC3339Nano, w.SoftDelete.EffectiveTime)
		if err != nil || effective.Before(created) || effective.After(at) {
			return fail()
		}
	}
	// SDK insertion serializes UTC as +00:00 while other readers may use Z.
	// Fingerprint semantic timestamps, not their equivalent wire spelling.
	w.TimeCreated = created.UTC().Format(time.RFC3339Nano)
	w.Updated = updated.UTC().Format(time.RFC3339Nano)
	for _, stamp := range []*string{&w.SoftDelete.EffectiveTime, &w.IAM.Uniform.LockedTime, &w.Retention.EffectiveTime} {
		if *stamp != "" {
			parsed, err := time.Parse(time.RFC3339Nano, *stamp)
			if err != nil {
				return fail()
			}
			*stamp = parsed.UTC().Format(time.RFC3339Nano)
		}
	}
	if w.IAM.LegacyUniform != nil && w.IAM.LegacyUniform.LockedTime != "" {
		parsed, err := time.Parse(time.RFC3339Nano, w.IAM.LegacyUniform.LockedTime)
		if err != nil {
			return fail()
		}
		w.IAM.LegacyUniform.LockedTime = parsed.UTC().Format(time.RFC3339Nano)
	}
	canonical, err := json.Marshal(w)
	if err != nil {
		return fail()
	}
	return backupHash(canonical), nil
}

// observeDeploymentControlAccess brackets the exact lock-object permission
// matrix with unchanged original bucket metadata and authenticated identity.
// Uniform access is required because Troubleshooter does not evaluate ACLs.
// https://docs.cloud.google.com/policy-intelligence/docs/troubleshoot-access
func (c *ReadClient) observeDeploymentControlAccess(ctx context.Context, a control.DeploymentApproval, original control.BucketDescriptor) (deploymentControlAccess, error) {
	return c.observeDeploymentControlAccessWithGuard(ctx, a, original, nil)
}

func (c *ReadClient) observeDeploymentControlAccessWithGuard(ctx context.Context, a control.DeploymentApproval, original control.BucketDescriptor, guard *deploymentDeletionGuardRequest) (deploymentControlAccess, error) {
	return c.observeDeploymentControlAccessWithOriginalRotation(ctx, a, original, guard, nil)
}

func (c *ReadClient) observeDeploymentControlAccessWithOriginalRotation(ctx context.Context, a control.DeploymentApproval, original control.BucketDescriptor, guard *deploymentDeletionGuardRequest, history *originalApplicationRotationHistory) (deploymentControlAccess, error) {
	fail := func() (deploymentControlAccess, error) {
		return deploymentControlAccess{}, storageError(StorageFailureIdentity, "deployment control access")
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	profile, probes, err := deploymentControlTargetForOriginalRotation(a, original, started, history)
	if err != nil {
		return fail()
	}
	var guardPolicy []byte
	if guard != nil {
		guardPolicy, err = parseDeploymentDeletionGuard(guard.Original, *guard, started)
		if err != nil || guard.Account != a.Scope().Account || guard.Project != a.Scope().Project {
			return fail()
		}
		probes = append(probes, deploymentControlDeletionProbes(*guard, original)...)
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
		ok := ctx.Err() == nil && !at.Before(previous) && at.Before(until) && a.ValidAt(at) && (history == nil || history.matches(a, at))
		previous = at
		return ok
	}
	if !fresh() {
		return fail()
	}
	readIdentity := func(common commandContext) (commandContext, error) {
		if guard == nil {
			identity, err := c.readSDKIdentity(ctx, common)
			return identity, err
		}
		identity, current, err := c.readSDKGuardedIdentity(ctx, common, *guard)
		if err != nil || !bytes.Equal(current, guardPolicy) {
			return commandContext{}, errBackupDeny
		}
		return identity, nil
	}
	common, err := readIdentity(commandContext{account: a.Scope().Account, project: profile.Project})
	if err != nil || !fresh() {
		return fail()
	}
	plan, when, err := controlPlanForOriginalRotation(a, history, previous)
	if err != nil {
		return fail()
	}
	creation, err := plan.ControlBucketRequest(when(previous))
	if err != nil {
		return fail()
	}
	readBucket := func() (string, error) {
		raw, err := c.readCreatedControlBucketMetadata(ctx, common, profile.Name)
		if err != nil || !fresh() {
			return "", storageError(StorageFailureIdentity, "deployment control bucket read")
		}
		return compareDeploymentControlBucket(raw, profile, original, creation, common.projectNumber, previous)
	}
	before, err := readBucket()
	if err != nil {
		return fail()
	}
	access := backupAccessReader{client: c, common: common, request: c.identitySnapshotRequest()}
	type row struct {
		Probe    IAMProbe
		Decision backupAccessDecision
	}
	rows := make([]row, 0, len(probes))
	decisions, err := access.readDecisions(ctx, probes)
	if err != nil || !fresh() {
		return fail()
	}
	for n, probe := range probes {
		rows = append(rows, row{probe.Probe, decisions[n]})
	}
	deletePermission, err := access.readControlDeletePermission(ctx, sdkControlDeletePermissionTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber, Bucket: profile.Name, Environment: a.Scope().Environment})
	if err != nil || !fresh() {
		return fail()
	}
	after, err := readBucket()
	if err != nil || before != after {
		return fail()
	}
	identity, err := readIdentity(common)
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
		LockDeletePermission                controlDeletePermission
		Guard                               json.RawMessage `json:"Guard,omitempty"`
	}{"DeploymentControlAccessV2", a.Scope(), original, common.projectNumber, before, started, until, rows, deletePermission, guardPolicy})
	if err != nil || !fresh() {
		return fail()
	}
	guardHash := ""
	var pinnedGuard deploymentDeletionGuardRequest
	if guard != nil {
		guardHash = backupHash(guardPolicy)
		pinnedGuard = *guard
		pinnedGuard.Original = bytes.Clone(guardPolicy)
	}
	return deploymentControlAccess{scope: a.Scope(), original: original, projectNumber: common.projectNumber, observedAt: started, validUntil: until, document: raw, guardSHA256: guardHash, guard: pinnedGuard, rotationHistory: history}, nil
}
