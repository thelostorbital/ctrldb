// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// This receipt preserves the reviewed network body, pre-generated request UUID,
// both project-wide absence observations, exact IAM decision and fixed deadline.
// It is forensic preparation evidence, not approval, creation custody, a retry
// token or permission to delete a resource with the same name.
type networkPreparationReceipt struct {
	Schema      string                 `json:"schema"`
	PlanSHA256  string                 `json:"planSha256"`
	Target      sdkNetworkInsertTarget `json:"target"`
	Permissions json.RawMessage        `json:"permissions"`
	ObservedAt  time.Time              `json:"observedAt"`
	ValidUntil  time.Time              `json:"validUntil"`
}

// Kept in memory for the one dispatch attempt. A journaled copy of document
// cannot reconstruct the live permission observation after a process restart.
type plannedNetworkPreparation struct {
	target      sdkNetworkInsertTarget
	permissions PlannedNetworkPermissions
	document    []byte
	validUntil  time.Time
}

func (p plannedNetworkPreparation) JSON() []byte { return bytes.Clone(p.document) }

func networkTargetFromPlan(plan provision.Plan, requestID string, at time.Time) (sdkNetworkInsertTarget, time.Time, error) {
	fail := func() (sdkNetworkInsertTarget, time.Time, error) {
		return sdkNetworkInsertTarget{}, time.Time{}, errNetworkInsert
	}
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" {
		return fail()
	}
	requests, err := plan.NetworkRequests(at)
	if err != nil {
		return fail()
	}
	var request provision.NetworkCreationRequest
	for _, candidate := range requests {
		if candidate.ResourceID == "network" {
			request = candidate
		}
	}
	if request.ResourceID != "network" || request.Collection != "networks" || request.Project != review.Project || request.Region != "" || len(request.DependsOn) != 0 || len(request.IndirectResources) != 1 || request.IndirectResources[0] != "provider-created default routes" {
		return fail()
	}
	target := sdkNetworkInsertTarget{Account: review.Account, Project: review.Project, RequestID: requestID, Body: bytes.Clone(request.Body)}
	if !target.valid() {
		return fail()
	}
	return target, review.ExpiresAt, nil
}

// observePlannedNetworkPreparation selects the exact saved request and brackets
// its IAM decision with full unfiltered absence reads. The caller supplies its
// original fixed deadline; this function cannot extend it.
func (c *ReadClient) observePlannedNetworkPreparation(ctx context.Context, plan provision.Plan, requestID string, until time.Time) (plannedNetworkPreparation, error) {
	fail := func() (plannedNetworkPreparation, error) {
		return plannedNetworkPreparation{}, &ReadError{kind: ReadFailureIdentity, source: "planned network preparation"}
	}
	if c == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	target, planUntil, err := networkTargetFromPlan(plan, requestID, started)
	if err != nil || started.IsZero() || !started.Before(until) || until.After(started.Add(c.evidenceTTL)) {
		return fail()
	}
	if planUntil.Before(until) {
		until = planUntil
	}
	readCtx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	permissions, err := c.ObservePlannedNetworkPermissions(readCtx, plan)
	finished := c.clock().UTC()
	if err != nil || readCtx.Err() != nil || finished.Before(started) || !finished.Before(until) || !permissions.FreshFor(plan, finished) || permissions.projectNumber == "" {
		return fail()
	}
	if permissions.validUntil.Before(until) {
		until = permissions.validUntil
	}
	review, err := plan.Review(finished)
	if err != nil || review.Validity != "current" || !finished.Before(until) {
		return fail()
	}
	receipt := networkPreparationReceipt{"DeploymentNetworkPreparationV1", review.DocumentSHA256, target, permissions.JSON(), started, until}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) == 0 || len(raw) > 128<<10 || !validNetworkPreparationReceipt(raw, plan, target, permissions, finished) {
		return fail()
	}
	return plannedNetworkPreparation{target: target, permissions: permissions, document: raw, validUntil: until}, nil
}

// The live permission observation is a required separate input. A copied saved
// receipt cannot recreate that observation or authorize a later dispatch.
func validNetworkPreparationReceipt(raw []byte, plan provision.Plan, target sdkNetworkInsertTarget, permissions PlannedNetworkPermissions, at time.Time) bool {
	if len(raw) == 0 || len(raw) > 128<<10 || !permissions.FreshFor(plan, at) {
		return false
	}
	expected, _, err := networkTargetFromPlan(plan, target.RequestID, at)
	if err != nil || expected.Account != target.Account || expected.Project != target.Project || !bytes.Equal(expected.Body, target.Body) {
		return false
	}
	var receipt networkPreparationReceipt
	if decodeProviderJSON(raw, &receipt, false) != nil {
		return false
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(raw, canonical) || receipt.Schema != "DeploymentNetworkPreparationV1" || receipt.Target.Account != target.Account || receipt.Target.Project != target.Project || receipt.Target.RequestID != target.RequestID || !bytes.Equal(receipt.Target.Body, target.Body) || !bytes.Equal(receipt.Permissions, permissions.JSON()) {
		return false
	}
	review, err := plan.Review(at)
	return err == nil && review.Validity == "current" && receipt.PlanSHA256 == review.DocumentSHA256 && !receipt.ObservedAt.Before(review.CreatedAt) && !receipt.ObservedAt.After(permissions.observedAt) && !at.Before(receipt.ObservedAt) && at.Before(receipt.ValidUntil) && !receipt.ValidUntil.After(review.ExpiresAt) && !receipt.ValidUntil.After(permissions.validUntil)
}
