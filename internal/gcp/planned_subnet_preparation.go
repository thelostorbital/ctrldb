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

// Derive the exact child insertion from the saved review and original parent
// submission. This validates lineage, not custody: admission still requires
// original durable records, completed parent verification, explicit approval,
// and continuous ownership. A listed or reconstructed parent is never input.
func subnetTargetFromPlan(plan provision.Plan, resourceID string, parent networkSubmission, requestID string, at time.Time) (sdkSubnetInsertTarget, time.Time, error) {
	fail := func() (sdkSubnetInsertTarget, time.Time, error) {
		return sdkSubnetInsertTarget{}, time.Time{}, errSubnetInsert
	}
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" || (resourceID != "subnet" && resourceID != "restore-subnet") || parent.dispatchedAt.Before(review.CreatedAt) || parent.receivedAt.After(at) || requestID == parent.target.RequestID {
		return fail()
	}
	original, err := parseNetworkSubmission(parent.response, parent.target, parent.dispatchedAt, parent.receivedAt)
	if err != nil || original.networkID != parent.networkID || original.networkName != parent.networkName || original.operationID != parent.operationID || original.operationName != parent.operationName || original.target.Account != review.Account || original.target.Project != review.Project {
		return fail()
	}
	requests, err := plan.NetworkRequests(at)
	if err != nil {
		return fail()
	}
	var network, subnet provision.NetworkCreationRequest
	for _, r := range requests {
		if r.ResourceID == "network" {
			network = r
		}
		if r.ResourceID == resourceID {
			subnet = r
		}
	}
	if network.Collection != "networks" || network.Project != review.Project || network.Region != "" || !bytes.Equal(network.Body, original.target.Body) || subnet.Collection != "subnetworks" || subnet.Project != review.Project || len(subnet.DependsOn) != 1 || subnet.DependsOn[0] != "network" || len(subnet.IndirectResources) != 1 || subnet.IndirectResources[0] != "provider-created subnet routes" {
		return fail()
	}
	var networkBody provisionedNetworkBody
	var subnetBody provisionedSubnetBody
	if json.Unmarshal(network.Body, &networkBody) != nil || json.Unmarshal(subnet.Body, &subnetBody) != nil || networkBody.Description == "" || subnetBody.Description != networkBody.Description || subnetBody.Network != "projects/"+review.Project+"/global/networks/"+original.networkName {
		return fail()
	}
	target := sdkSubnetInsertTarget{Account: review.Account, Project: review.Project, Region: subnet.Region, RequestID: requestID, NetworkID: original.networkID, Body: bytes.Clone(subnet.Body)}
	if !target.valid() {
		return fail()
	}
	return target, review.ExpiresAt, nil
}

// Connect saved-plan selection to the concrete provider preparation reader.
// The plan cannot extend the caller's deadline. Legacy reviews lacking subnet
// ownership metadata remain readable but cannot enter this path.
func (c *ReadClient) observePlannedSubnetPreparation(ctx context.Context, plan provision.Plan, resourceID string, parent networkSubmission, children []subnetParentAttachment, requestID string, until time.Time) (sdkSubnetInsertTarget, subnetPreparation, error) {
	fail := func() (sdkSubnetInsertTarget, subnetPreparation, error) {
		return sdkSubnetInsertTarget{}, subnetPreparation{}, &ReadError{kind: ReadFailureIdentity, source: "planned subnet preparation"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || (resourceID == "subnet" && len(children) != 0) || (resourceID == "restore-subnet" && len(children) != 1) {
		return fail()
	}
	started := c.clock().UTC()
	target, planUntil, err := subnetTargetFromPlan(plan, resourceID, parent, requestID, started)
	if err != nil {
		return fail()
	}
	if planUntil.Before(until) {
		until = planUntil
	}
	if len(children) == 1 {
		if requestID == children[0].submission.target.RequestID {
			return fail()
		}
		expected, _, err := subnetTargetFromPlan(plan, "subnet", parent, children[0].submission.target.RequestID, started)
		if err != nil || subnetRouteTargetDigest(expected) != subnetRouteTargetDigest(children[0].submission.target) {
			return fail()
		}
	}
	before, err := c.observeSubnetParent(ctx, parent, children, until)
	if err != nil {
		return fail()
	}
	if before.validUntil.Before(until) {
		until = before.validUntil
	}
	prepared, err := c.observeSubnetPreparation(ctx, target, until)
	if err != nil {
		return fail()
	}
	after, err := c.observeSubnetParent(ctx, parent, children, until)
	if err != nil || after.projectNumber != before.projectNumber || after.projectNumber != prepared.baseline.projectNumber || !bytes.Equal(after.network, before.network) || !bytes.Equal(after.operation, before.operation) || !bytes.Equal(after.subnet, before.subnet) {
		return fail()
	}
	finished := c.clock().UTC()
	if finished.Before(started) || ctx.Err() != nil || !prepared.validFor(target, finished) {
		return fail()
	}
	prepared.parentBefore = before
	prepared.parentAfter = after
	return target, prepared, nil
}
