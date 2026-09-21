// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"time"
)

// PlannedDiskPermissions is creation-specific evidence. It cannot authorize
// modification of an existing disk, establish custody or replace approval.
type PlannedDiskPermissions struct {
	planHash, resourceID   string
	observedAt, validUntil time.Time
	document               []byte
	creation               ProjectIAMObservation
	label                  diskLabelIAMWire
}

func (p PlannedDiskPermissions) JSON() []byte { return bytes.Clone(p.document) }
func (p PlannedDiskPermissions) FreshFor(plan provision.Plan, id string, at time.Time) bool {
	review, err := plan.Review(at)
	return err == nil && review.Validity == "current" && len(p.document) > 0 && p.planHash == review.DocumentSHA256 && p.resourceID == id && !at.Before(p.observedAt) && at.Before(p.validUntil) && p.creation.GrantedFor(ProjectIAMRequest{Account: review.Account, Project: review.Project, Permission: "compute.disks.create"}, at) && p.label.Decision.granted()
}

// ObservePlannedDiskPermissions checks the project creation permission and
// inherited labeling permission with the exact future disk's condition context.
// This is only valid for the closed insert profile: an absent child, no child
// IAM policy, and no Resource Manager tags in the request (labels are distinct).
// A new child inherits the project's allow/deny policies and effective tags;
// PAB rules select Resource Manager ancestors, not individual Compute disks.
// https://docs.cloud.google.com/iam/docs/resource-hierarchy-access-control
// https://docs.cloud.google.com/iam/docs/deny-overview
// https://docs.cloud.google.com/resource-manager/docs/tags/tags-overview
// https://docs.cloud.google.com/policy-intelligence/docs/troubleshoot-access
// Both rows require PAB-inclusive SDK decisions. The labeling row must echo
// the exact future disk context and is valid only under these closed inheritance
// assumptions; the project creation decision does not stand in for it.
// An existing child must NEVER use this inheritance path. No fallback from a
// failed child query is performed. Absence is independently refreshed at end.
func (c *ReadClient) ObservePlannedDiskPermissions(ctx context.Context, plan provision.Plan, id string, absence PlannedDiskAbsence, source PlannedBootSource) (PlannedDiskPermissions, error) {
	fail := func() (PlannedDiskPermissions, error) {
		return PlannedDiskPermissions{}, &ReadError{kind: ReadFailureIdentity, source: "planned disk permissions"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	request, err := plan.DiskRequest(id, started)
	if err != nil || !absence.FreshFor(plan, id, started) {
		return fail()
	}
	if request.ExpectedImage != nil && !source.FreshFor(plan, started) {
		return fail()
	}
	review, err := plan.Review(started)
	if err != nil {
		return fail()
	}
	probes, err := plannedDiskPermissionProbes(review.Account, request)
	if err != nil {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	for _, end := range []time.Time{review.ExpiresAt, absence.validUntil} {
		if end.Before(until) {
			until = end
		}
	}
	if request.ExpectedImage != nil && source.validUntil.Before(until) {
		until = source.validUntil
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: review.Account, project: request.Project, zone: request.Zone})
	if err != nil {
		return PlannedDiskPermissions{}, err
	}
	creationRequest := ProjectIAMRequest{Account: review.Account, Project: request.Project, Permission: "compute.disks.create"}
	creation, err := c.ObserveProjectIAM(ctx, creationRequest)
	if err != nil {
		return PlannedDiskPermissions{}, err
	}
	checked := c.clock().UTC()
	if ctx.Err() != nil || checked.Before(started) || !checked.Before(until) || creation.projectNumber != common.projectNumber || !creation.GrantedFor(creationRequest, checked) {
		return fail()
	}
	if creation.validUntil.Before(until) {
		until = creation.validUntil
	}
	var body provisionedDiskBody
	if json.Unmarshal(request.Body, &body) != nil {
		return fail()
	}
	label, err := c.readDiskLabelIAM(ctx, common, diskLabelIAMTarget{review.Account, request.Project, request.Zone, body.Name}, until)
	if err != nil {
		return PlannedDiskPermissions{}, err
	}
	if !label.Decision.granted() {
		return fail()
	}
	previous := c.clock().UTC()
	if ctx.Err() != nil || previous.Before(checked) || !previous.Before(until) {
		return fail()
	}
	var rows []IAMPermissionDecision
	for _, probe := range probes {
		rows = append(rows, IAMPermissionDecision{IAMProbe: probe, Decision: IAMDecisionGranted})
	}
	current, err := c.ObservePlannedDiskAbsence(ctx, plan, id)
	if err != nil {
		return PlannedDiskPermissions{}, err
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(previous) || !finished.Before(until) || !current.FreshFor(plan, id, finished) || !creation.GrantedFor(creationRequest, finished) || (request.ExpectedImage != nil && !source.FreshFor(plan, finished)) {
		return fail()
	}
	if current.validUntil.Before(until) {
		until = current.validUntil
	}
	var bootSource json.RawMessage
	if request.ExpectedImage != nil {
		bootSource = source.source.JSON()
	}
	document, err := json.Marshal(struct {
		Schema, PlanSHA256, ResourceID string
		ObservedAt, ValidUntil         time.Time
		Rows                           []IAMPermissionDecision
		ProjectCreation                json.RawMessage
		LabelContext                   diskLabelIAMWire
		Absence                        json.RawMessage
		BootSource                     json.RawMessage `json:",omitempty"`
	}{"PlannedDiskPermissionsV1", review.DocumentSHA256, id, started, until, rows, creation.JSON(), label, current.JSON(), bootSource})
	if err != nil {
		return fail()
	}
	return PlannedDiskPermissions{review.DocumentSHA256, id, started, until, document, creation, label}, nil
}

func plannedDiskPermissionProbes(account string, r provision.DiskCreationRequest) ([]IAMProbe, error) {
	// Recheck the closed transport profile; in particular no resourceTags or
	// source snapshot/KMS fields may slip into a creation-inheritance proof.
	target := sdkDiskInsertTarget{Account: account, Project: r.Project, Zone: r.Zone, RequestID: "00000000-0000-4000-8000-000000000001", Body: r.Body}
	if !target.valid() {
		return nil, errDiskInsert
	}
	var body provisionedDiskBody
	if json.Unmarshal(r.Body, &body) != nil {
		return nil, errDiskInsert
	}
	root := "projects/" + r.Project
	project := IAMProbe{StepID: r.ResourceID, Principal: account, Permission: "compute.disks.create", FullResourceName: "//cloudresourcemanager.googleapis.com/" + root, ResourceName: root, ResourceType: iamResourceTypeProject, ResourceService: "cloudresourcemanager.googleapis.com", Expected: IAMDecisionGranted}
	label := project
	label.Permission = "compute.disks.setLabels"
	label.ResourceName = root + "/zones/" + r.Zone + "/disks/" + body.Name
	label.ResourceType = iamResourceTypeDisk
	label.ResourceService = "compute.googleapis.com"
	if r.ResourceID != "boot-disk" && r.ResourceID != "data-disk" {
		return nil, errDiskInsert
	}
	return []IAMProbe{project, label}, nil
}
