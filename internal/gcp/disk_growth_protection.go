// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// originalBackupConfiguration reconstructs read targets from the completed
// operation. It does not refresh the original approval or prove current IAM.
func (s *diskGrowthSource) originalBackupConfiguration() (BackupConfigurationRequest, error) {
	fail := func() (BackupConfigurationRequest, error) { return BackupConfigurationRequest{}, errDiskGrowthRecovery }
	if s == nil || !s.unchanged() {
		return fail()
	}
	// The source plan was fully parsed and bound to its original approval.
	var plan struct{ Manifest json.RawMessage }
	if json.Unmarshal(s.plan.JSON(), &plan) != nil {
		return fail()
	}
	document, err := config.DecodeManifest(plan.Manifest)
	if err != nil {
		return fail()
	}
	c, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		return fail()
	}
	tags, err := s.originalBackupTags()
	if err != nil {
		return fail()
	}
	writers, err := s.originalBackupWriters()
	if err != nil {
		return fail()
	}
	var r BackupConfigurationRequest
	for _, kind := range []string{"backup", "dr-backup"} {
		bucket, err := s.originalBackupBucket(kind)
		if err != nil {
			return fail()
		}
		class, value, writer := BackupHome, tags.Home, writers.Home
		if kind == "dr-backup" {
			class, value, writer = BackupDR, tags.DR, writers.DR
		}
		request := BackupDenyRequest{Configuration: c, Class: class, ProjectNumber: s.number, TagKeyID: tags.Key, TagValueID: value, Writer: writer}
		request, uid, err := s.originalBackupDeny(kind+"-deny", bucket, request)
		if err != nil {
			return fail()
		}
		if kind == "backup" {
			r.Home, r.HomeBucket, r.HomePolicyUID = request, bucket, uid
		} else {
			r.DR, r.DRBucket, r.DRPolicyUID = request, bucket, uid
		}
	}
	if validateBackupConfiguration(r) != nil || !s.unchanged() {
		return fail()
	}
	return r, nil
}

func (s *diskGrowthSource) originalBackupDeny(kind string, bucket control.BucketDescriptor, request BackupDenyRequest) (BackupDenyRequest, string, error) {
	fail := func() (BackupDenyRequest, string, error) { return BackupDenyRequest{}, "", errDiskGrowthRecovery }
	if kind != "backup-deny" && kind != "dr-backup-deny" {
		return fail()
	}
	record, err := s.originalBackupRecord(kind)
	var operation map[string]json.RawMessage
	if err != nil || decodeVersionJSON(record.Result.Response, &operation) != nil || operationFailed(record.Result.Response) {
		return fail()
	}
	var body provision.BackupDenyBody
	if !canonicalGrowthRecord(record.Intent.Request.Body, &body) || body.Class != request.Class || body.Bucket != bucket.Identity.Name {
		return fail()
	}
	request.PolicyID = body.PolicyID
	target, err := backupTarget(request)
	if err != nil || bucket.Identity.Project != s.inputs.Project || bucket.Identity.Name != target.bucket || bucket.Identity.Location != target.location {
		return fail()
	}
	policy, err := RenderBackupDenyPolicy(request)
	if err != nil {
		return fail()
	}
	want := sdkBackupStorageTarget{Account: s.inputs.Account, Project: s.inputs.Project, Kind: kind, RequestID: record.Intent.RequestID, Parent: "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F" + s.number + "/denypolicies", PolicyID: body.PolicyID, Body: policy.JSON()}
	var observed BackupDenyObservation
	if !sameGrowthRecord(record.Preparation.Target, want) || !canonicalGrowthRecord(record.Proof.Result, &observed) || observed.Name != policy.Name() || !backupUID.MatchString(observed.UID) || !iamEtagPattern.MatchString(observed.Etag) || observed.PolicySHA256 != policy.PolicySHA256() || observed.BindingSHA256 != policy.BindingSHA256() {
		return fail()
	}
	if !iamValidUTC(observed.CreatedAt) || !iamValidUTC(observed.UpdatedAt) || !iamValidUTC(observed.ObservedAt) || observed.CreatedAt.Before(record.Intent.DispatchedAt.Add(-5*time.Minute)) || observed.CreatedAt.After(record.Proof.ObservedAt) || observed.UpdatedAt.Before(observed.CreatedAt) || observed.UpdatedAt.After(record.Proof.ObservedAt) || observed.ObservedAt.Before(record.Result.ReceivedAt) || observed.ObservedAt.After(record.Proof.ObservedAt) || !record.Proof.ObservedAt.Before(record.Preparation.ValidUntil) {
		return fail()
	}
	tags := observed.Tags
	parent := "//storage.googleapis.com/projects/_/buckets/" + bucket.Identity.Name
	if tags.KeyID != request.TagKeyID || tags.ValueID != request.TagValueID || tags.Parent != parent || tags.Location != bucket.Identity.Location || tags.BindingName != "tagBindings/"+url.PathEscape(parent)+"/"+request.TagValueID || !iamEtagPattern.MatchString(tags.KeyEtag) || !iamEtagPattern.MatchString(tags.ValueEtag) || !storageSHA256Pattern.MatchString(tags.SHA256) || !s.unchanged() {
		return fail()
	}
	return request, observed.UID, nil
}

var errGrowthProtection = errors.New("disk growth requires fresh protection and access checks for the original backup resources")

type diskGrowthProtection struct {
	SourceSHA256, RequestSHA256 string
	Access                      BackupAccessObservation
	ObservedAt, ValidUntil      time.Time
}

// This read-only gate evaluates current protection and the existing closed IAM
// matrix. Backup availability, host readiness, cost and mutation admission are
// separate prerequisites; no storage probe or host permit is issued here.
func (c *ReadClient) readDiskGrowthProtection(ctx context.Context, source *diskGrowthSource) (diskGrowthProtection, error) {
	if c == nil || c.boundary == nil {
		return diskGrowthProtection{}, errGrowthProtection
	}
	return observeGrowthProtection(ctx, source, c.clock, c.evidenceTTL, c.ObserveBackupAccess)
}

func observeGrowthProtection(ctx context.Context, source *diskGrowthSource, clock func() time.Time, ttl time.Duration, read func(context.Context, string, BackupConfigurationRequest) (BackupAccessObservation, error)) (diskGrowthProtection, error) {
	// Refusals are numbered in source order ("protection step N").
	fail := func(step int) (diskGrowthProtection, error) {
		stage := fmt.Sprintf("protection step %d", step)
		if source != nil && !source.unchanged() {
			stage += " > source records changed"
		}
		return diskGrowthProtection{}, refusalError{errGrowthProtection, stage}
	}
	if ctx == nil || ctx.Err() != nil || source == nil || clock == nil || ttl <= 0 || read == nil {
		return fail(1)
	}
	started := clock().UTC()
	until := started.Add(ttl)
	previous := started
	current := func() bool {
		now := clock().UTC()
		valid := ctx.Err() == nil && iamValidUTC(now) && !now.Before(previous) && !now.Before(source.completion.CompletedAt) && now.Before(until) && source.unchanged()
		previous = now
		return valid
	}
	if !iamValidUTC(started) || !current() {
		return fail(2)
	}
	ctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	request, err := source.originalBackupConfiguration()
	if err != nil || !current() {
		return fail(3)
	}
	binding, err := backupConfigurationRequestBinding(request)
	if err != nil {
		return fail(4)
	}
	access, err := read(ctx, source.inputs.Account, request)
	if err != nil {
		return diskGrowthProtection{}, refusalError{errGrowthProtection, refusalStage("protection step 5", err)}
	}
	if !current() || access.ObservedAt().Before(started) || !access.MatchesConfiguration(request, source.inputs.Account, previous) {
		return fail(5)
	}
	if access.ValidUntil().Before(until) {
		until = access.ValidUntil()
	}
	if !current() {
		return fail(6)
	}
	files, err := source.recordsJSON()
	if err != nil || !current() {
		return fail(7)
	}
	return diskGrowthProtection{backupHash(files), binding, access, started, until}, nil
}
