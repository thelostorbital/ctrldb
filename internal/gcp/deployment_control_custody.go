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

type deploymentControlCreationRecord struct {
	Schema                         string
	Scope                          control.DeploymentOwnershipScope
	Intent, Response, Verification json.RawMessage
	ValidUntil                     time.Time
}
type deploymentControlIntentRecord struct {
	Schema                 string
	Approval               json.RawMessage
	Request                provision.ControlBucketCreationRequest
	Admission              []byte
	IntendedAt, ValidUntil time.Time
}
type deploymentControlResponseRecord struct {
	Schema, ApprovalSHA256   string
	Response                 []byte
	TransportSucceeded       bool
	DispatchedAt, ReceivedAt time.Time
}
type deploymentControlVerificationRecord struct {
	Schema                 string
	Evidence               []byte
	Succeeded              bool
	ObservedAt, ValidUntil time.Time
}

func decodeControlCreationRecord(raw []byte, target any) error {
	if decodeProviderJSON(raw, target, false) != nil {
		return errControlBucketInsert
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(canonical, raw) {
		return errControlBucketInsert
	}
	return nil
}

// This decoder validates linkage, not provenance. Only the opaque evidence
// issued by the completed controller may enter observeCreatedControlAccess.
// A standalone JSON document or matching provider descriptor grants no custody.
func controlSubmissionFromCreation(raw []byte, approval control.DeploymentApproval, at time.Time) (controlBucketSubmission, error) {
	fail := func() (controlBucketSubmission, error) { return controlBucketSubmission{}, errControlBucketInsert }
	var creation deploymentControlCreationRecord
	var intent deploymentControlIntentRecord
	var response deploymentControlResponseRecord
	var verification deploymentControlVerificationRecord
	if !approval.ValidAt(at) || len(raw) > control.MaxEnvelopeBytes+(1<<20) || decodeControlCreationRecord(raw, &creation) != nil || creation.Schema != "DeploymentControlBucketCreationV1" || creation.Scope != approval.Scope() || decodeControlCreationRecord(creation.Intent, &intent) != nil || decodeControlCreationRecord(creation.Response, &response) != nil || decodeControlCreationRecord(creation.Verification, &verification) != nil {
		return fail()
	}
	if intent.Schema != "DeploymentControlBucketIntentV1" || !bytes.Equal(intent.Approval, approval.JSON()) || !approval.ValidAt(intent.IntendedAt) || !iamValidUTC(intent.ValidUntil) || !intent.IntendedAt.Before(intent.ValidUntil) || intent.ValidUntil.After(approval.ValidUntil()) || len(intent.Admission) == 0 || len(intent.Admission) > 128<<10 || !json.Valid(intent.Admission) {
		return fail()
	}
	plan, err := provision.Parse(approval.PlanJSON())
	if err != nil {
		return fail()
	}
	request, err := plan.ControlBucketRequest(intent.IntendedAt)
	if err != nil || request.ResourceID != intent.Request.ResourceID || request.Project != intent.Request.Project || request.Location != intent.Request.Location || !bytes.Equal(request.Body, intent.Request.Body) {
		return fail()
	}
	if response.Schema != "DeploymentControlBucketResponseV1" || response.ApprovalSHA256 != approval.Scope().EnvelopeSHA256 || !response.TransportSucceeded || response.DispatchedAt.Before(intent.IntendedAt) || !response.ReceivedAt.Before(intent.ValidUntil) {
		return fail()
	}
	if verification.Schema != "DeploymentControlBucketVerificationAttemptV1" || !verification.Succeeded || !iamValidUTC(verification.ObservedAt) || verification.ObservedAt.Before(response.ReceivedAt) || verification.ObservedAt.After(at) || !verification.ObservedAt.Before(intent.ValidUntil) || !iamValidUTC(verification.ValidUntil) || !verification.ObservedAt.Before(verification.ValidUntil) {
		return fail()
	}
	until := verification.ValidUntil
	if intent.ValidUntil.Before(until) {
		until = intent.ValidUntil
	}
	if !creation.ValidUntil.Equal(until) {
		return fail()
	}
	var proof controlBucketCreationVerification
	if decodeControlCreationRecord(verification.Evidence, &proof) != nil || proof.Schema != "ControlBucketCreationVerificationV1" || !bytes.Equal(proof.OriginalResponse, response.Response) || !proof.DispatchedAt.Equal(response.DispatchedAt) || !proof.ReceivedAt.Equal(response.ReceivedAt) || !proof.ValidUntil.Equal(verification.ValidUntil) || !iamValidUTC(proof.ObservedAt) || proof.ObservedAt.Before(response.ReceivedAt) || proof.ObservedAt.After(verification.ObservedAt) || len(proof.Observations) != 2 {
		return fail()
	}
	target := sdkControlBucketInsertTarget{Account: approval.Scope().Account, Project: request.Project, Body: request.Body}
	if proof.Target.Account != target.Account || proof.Target.Project != target.Project || !bytes.Equal(proof.Target.Body, target.Body) {
		return fail()
	}
	submission, err := parseControlBucketSubmission(response.Response, target, proof.ProjectNumber, response.DispatchedAt, response.ReceivedAt)
	if err != nil || submission.settingsSHA256 != proof.SettingsSHA256 {
		return fail()
	}
	profile, _, err := controlBucketSubmissionRequest(target)
	if err != nil {
		return fail()
	}
	for _, observation := range proof.Observations {
		hash, err := compareDeploymentControlBucket(observation, profile, submission.original, request, proof.ProjectNumber, verification.ObservedAt)
		if err != nil || hash != submission.settingsSHA256 {
			return fail()
		}
	}
	return submission, nil
}

// Creation evidence remains historical: revalidation always reads current
// credentials, original incarnation and exact lock permissions. An expired
// historical readback never extends approval or substitutes for these live reads.
func (c *ReadClient) observeCreatedControlAccess(ctx context.Context, approval control.DeploymentApproval, evidence control.DeploymentControlBucketCreationEvidence) (deploymentControlAccess, error) {
	return c.observeCreatedControlAccessWithGuard(ctx, approval, evidence, nil)
}

func (c *ReadClient) observeCreatedGuardedControlAccess(ctx context.Context, approval control.DeploymentApproval, evidence control.DeploymentControlBucketCreationEvidence, guard deploymentDeletionGuardRequest) (deploymentControlAccess, error) {
	guard.Original = bytes.Clone(guard.Original)
	return c.observeCreatedControlAccessWithGuard(ctx, approval, evidence, &guard)
}

func (c *ReadClient) observeCreatedControlAccessWithGuard(ctx context.Context, approval control.DeploymentApproval, evidence control.DeploymentControlBucketCreationEvidence, guard *deploymentDeletionGuardRequest) (deploymentControlAccess, error) {
	fail := func() (deploymentControlAccess, error) { return deploymentControlAccess{}, errControlBucketInsert }
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	submission, err := controlSubmissionFromCreation(evidence.JSON(), approval, started)
	if err != nil {
		return fail()
	}
	access, err := c.observeDeploymentControlAccessWithGuard(ctx, approval, submission.original, guard)
	at := c.clock().UTC()
	if err != nil || ctx.Err() != nil || at.Before(started) || access.projectNumber != submission.projectNumber || !access.freshFor(approval, submission.original, at) {
		return fail()
	}
	return access, nil
}
