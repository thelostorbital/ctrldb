// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type deploymentAuditCreationRecord struct {
	Schema                         string
	Scope                          control.DeploymentOwnershipScope
	Intent, Response, Verification json.RawMessage
	ValidUntil                     time.Time
}
type deploymentAuditIntentRecord struct {
	Schema                 string
	Approval               json.RawMessage
	Request                provision.AuditBucketCreationRequest
	Admission              []byte
	IntendedAt, ValidUntil time.Time
}
type deploymentAuditResponseRecord struct {
	Schema, ApprovalSHA256   string
	Response                 []byte
	TransportSucceeded       bool
	DispatchedAt, ReceivedAt time.Time
}
type deploymentAuditVerificationRecord struct {
	Schema                 string
	Evidence               []byte
	Succeeded              bool
	ObservedAt, ValidUntil time.Time
}

func decodeAuditCreationRecord(raw []byte, target any) error {
	if decodeProviderJSON(raw, target, false) != nil {
		return errAuditBucketInsert
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(canonical, raw) {
		return errAuditBucketInsert
	}
	return nil
}

// This decoder validates linkage, not provenance. Only the opaque evidence
// issued by the completed controller may enter observeCreatedAuditBucket.
// A standalone JSON document or matching provider descriptor grants no custody.
func auditSubmissionFromCreation(raw []byte, approval control.DeploymentApproval, at time.Time) (auditBucketSubmission, error) {
	fail := func() (auditBucketSubmission, error) { return auditBucketSubmission{}, errAuditBucketInsert }
	var creation deploymentAuditCreationRecord
	var intent deploymentAuditIntentRecord
	var response deploymentAuditResponseRecord
	var verification deploymentAuditVerificationRecord
	if !approval.ValidAt(at) || len(raw) > control.MaxEnvelopeBytes+(1<<20) || decodeAuditCreationRecord(raw, &creation) != nil || creation.Schema != "DeploymentAuditBucketCreationV1" || creation.Scope != approval.Scope() || decodeAuditCreationRecord(creation.Intent, &intent) != nil || decodeAuditCreationRecord(creation.Response, &response) != nil || decodeAuditCreationRecord(creation.Verification, &verification) != nil {
		return fail()
	}
	if intent.Schema != "DeploymentAuditBucketIntentV1" || !bytes.Equal(intent.Approval, approval.JSON()) || !approval.ValidAt(intent.IntendedAt) || !iamValidUTC(intent.ValidUntil) || !intent.IntendedAt.Before(intent.ValidUntil) || intent.ValidUntil.After(approval.ValidUntil()) || len(intent.Admission) == 0 || len(intent.Admission) > 128<<10 || !json.Valid(intent.Admission) {
		return fail()
	}
	plan, err := provision.Parse(approval.PlanJSON())
	if err != nil {
		return fail()
	}
	request, err := plan.AuditBucketRequest(intent.IntendedAt)
	if err != nil || request.ResourceID != intent.Request.ResourceID || request.Project != intent.Request.Project || request.Location != intent.Request.Location || request.RetentionAfterOwnership != intent.Request.RetentionAfterOwnership || !bytes.Equal(request.Body, intent.Request.Body) {
		return fail()
	}
	if response.Schema != "DeploymentAuditBucketResponseV1" || response.ApprovalSHA256 != approval.Scope().EnvelopeSHA256 || !response.TransportSucceeded || response.DispatchedAt.Before(intent.IntendedAt) || !response.ReceivedAt.Before(intent.ValidUntil) {
		return fail()
	}
	if verification.Schema != "DeploymentAuditBucketVerificationAttemptV1" || !verification.Succeeded || !iamValidUTC(verification.ObservedAt) || verification.ObservedAt.Before(response.ReceivedAt) || verification.ObservedAt.After(at) || !verification.ObservedAt.Before(intent.ValidUntil) || !iamValidUTC(verification.ValidUntil) || !verification.ObservedAt.Before(verification.ValidUntil) {
		return fail()
	}
	until := verification.ValidUntil
	if intent.ValidUntil.Before(until) {
		until = intent.ValidUntil
	}
	if !creation.ValidUntil.Equal(until) {
		return fail()
	}
	var proof auditBucketCreationVerification
	if decodeAuditCreationRecord(verification.Evidence, &proof) != nil || proof.Schema != "AuditBucketCreationVerificationV1" || !bytes.Equal(proof.OriginalResponse, response.Response) || !proof.DispatchedAt.Equal(response.DispatchedAt) || !proof.ReceivedAt.Equal(response.ReceivedAt) || !proof.ValidUntil.Equal(verification.ValidUntil) || !iamValidUTC(proof.ObservedAt) || proof.ObservedAt.Before(response.ReceivedAt) || proof.ObservedAt.After(verification.ObservedAt) || len(proof.Observations) != 2 {
		return fail()
	}
	target := sdkAuditBucketInsertTarget{Account: approval.Scope().Account, Project: request.Project, Body: request.Body}
	if proof.Target.Account != target.Account || proof.Target.Project != target.Project || !bytes.Equal(proof.Target.Body, target.Body) {
		return fail()
	}
	submission, err := parseAuditBucketSubmission(response.Response, target, proof.ProjectNumber, response.DispatchedAt, response.ReceivedAt)
	if err != nil || submission.settingsSHA256 != proof.SettingsSHA256 {
		return fail()
	}
	profile, _, err := auditBucketSubmissionRequest(target)
	if err != nil {
		return fail()
	}
	for _, observation := range proof.Observations {
		hash, err := compareReviewedInitialBucket(observation, profile, submission.original, request.Body, proof.ProjectNumber, verification.ObservedAt, "0")
		if err != nil || hash != submission.settingsSHA256 {
			return fail()
		}
	}
	return submission, nil
}

// deploymentCreatedAuditBucket is a fresh readback of the original, still
// unlocked audit bucket. It proves neither IAM access nor ownership. The later
// control-lock/retention stages must establish their own admission conditions.
type deploymentCreatedAuditBucket struct {
	scope                  control.DeploymentOwnershipScope
	original               control.BucketDescriptor
	projectNumber          string
	observedAt, validUntil time.Time
	document               []byte
}

func (v deploymentCreatedAuditBucket) JSON() []byte { return bytes.Clone(v.document) }
func (v deploymentCreatedAuditBucket) freshFor(a control.DeploymentApproval, at time.Time) bool {
	return a.ValidAt(at) && v.scope == a.Scope() && v.original.Generation > 0 && v.projectNumber != "" && len(v.document) > 0 && !at.Before(v.observedAt) && at.Before(v.validUntil)
}

// Only in-process controller custody enters this boundary. Saved JSON is not
// importable evidence. Historical readback may expire, but re-observation must
// remain inside the original approval and must match the original incarnation.
func (c *ReadClient) observeCreatedAuditBucket(ctx context.Context, approval control.DeploymentApproval, evidence control.DeploymentAuditBucketCreationEvidence) (deploymentCreatedAuditBucket, error) {
	fail := func() (deploymentCreatedAuditBucket, error) {
		return deploymentCreatedAuditBucket{}, errAuditBucketInsert
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	submission, err := auditSubmissionFromCreation(evidence.JSON(), approval, started)
	if err != nil {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	if approval.ValidUntil().Before(until) {
		until = approval.ValidUntil()
	}
	proof, verifiedUntil, err := c.verifyAuditBucketReadback(ctx, submission, until)
	finished := c.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(started) || !finished.Before(verifiedUntil) || !approval.ValidAt(finished) {
		return fail()
	}
	raw, err := json.Marshal(struct {
		Schema                 string
		Scope                  control.DeploymentOwnershipScope
		CreationSHA256         string
		Readback               json.RawMessage
		ObservedAt, ValidUntil time.Time
	}{"DeploymentCreatedAuditBucketV1", approval.Scope(), backupHash(evidence.JSON()), proof, started, verifiedUntil})
	if err != nil {
		return fail()
	}
	result := deploymentCreatedAuditBucket{approval.Scope(), submission.original, submission.projectNumber, started, verifiedUntil, raw}
	at := c.clock().UTC()
	if ctx.Err() != nil || at.Before(finished) || !result.freshFor(approval, at) {
		return fail()
	}
	return result, nil
}
