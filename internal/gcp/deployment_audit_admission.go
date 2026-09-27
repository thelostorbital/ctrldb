// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// These concrete provider prerequisites are only one part of admission. The
// creation controller must additionally establish reviewed spending, safe
// cleanup and durable intent. This value cannot authorize an insert itself.
type deploymentBucketCreationPrerequisites struct {
	scope                  control.DeploymentOwnershipScope
	projectNumber          string
	request                provision.ControlBucketCreationRequest
	observedAt, validUntil time.Time
	document               []byte
}

func (p deploymentBucketCreationPrerequisites) JSON() []byte { return bytes.Clone(p.document) }
func (p deploymentBucketCreationPrerequisites) freshFor(a control.DeploymentApproval, at time.Time) bool {
	return a.ValidAt(at) && p.scope == a.Scope() && p.projectNumber != "" && len(p.document) > 0 && !at.Before(p.observedAt) && at.Before(p.validUntil)
}

func auditCreationTarget(a control.DeploymentApproval, at time.Time) (provision.AuditBucketCreationRequest, sdkAuditBucketInsertTarget, error) {
	fail := func() (provision.AuditBucketCreationRequest, sdkAuditBucketInsertTarget, error) {
		return provision.AuditBucketCreationRequest{}, sdkAuditBucketInsertTarget{}, storageError(StorageFailureIdentity, "audit creation approval")
	}
	if !a.ValidAt(at) {
		return fail()
	}
	plan, err := provision.Parse(a.PlanJSON())
	if err != nil {
		return fail()
	}
	request, err := plan.AuditBucketRequest(at)
	if err != nil {
		return fail()
	}
	target := sdkAuditBucketInsertTarget{Account: a.Scope().Account, Project: request.Project, Body: bytes.Clone(request.Body)}
	var body provisionedControlBucketBody
	if !target.valid() || json.Unmarshal(target.Body, &body) != nil || request.ResourceID != "audit" || request.Project != a.Scope().Project || request.Location != body.Location {
		return fail()
	}
	return request, target, nil
}

func (c *ReadClient) observeAuditCreationPrerequisites(ctx context.Context, a control.DeploymentApproval) (deploymentBucketCreationPrerequisites, error) {
	return c.observeBucketCreationPrerequisites(ctx, a, "audit")
}

func (c *ReadClient) observeBucketCreationPrerequisites(ctx context.Context, a control.DeploymentApproval, resourceID string) (deploymentBucketCreationPrerequisites, error) {
	fail := func() (deploymentBucketCreationPrerequisites, error) {
		return deploymentBucketCreationPrerequisites{}, storageError(StorageFailureIdentity, "initial bucket creation prerequisites")
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	var request provision.ControlBucketCreationRequest
	var target sdkControlBucketInsertTarget
	plan, err := provision.Parse(a.PlanJSON())
	if err != nil || !a.ValidAt(started) {
		return fail()
	}
	switch resourceID {
	case "audit":
		var audit provision.AuditBucketCreationRequest
		audit, err = plan.AuditBucketRequest(started)
		request = provision.ControlBucketCreationRequest{ResourceID: audit.ResourceID, Project: audit.Project, Location: audit.Location, Body: bytes.Clone(audit.Body)}
	case "control":
		request, err = plan.ControlBucketRequest(started)
	default:
		return fail()
	}
	target = sdkControlBucketInsertTarget{Account: a.Scope().Account, Project: request.Project, Body: bytes.Clone(request.Body)}
	seconds := "2592000"
	if resourceID == "audit" {
		seconds = "0"
	}
	if err != nil || request.ResourceID != resourceID || request.Project != a.Scope().Project || !target.validSoftDelete(seconds) {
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
	common, _, err := c.readIdentity(ctx, commandContext{account: target.Account, project: target.Project})
	if err != nil {
		return deploymentBucketCreationPrerequisites{}, err
	}
	if !fresh() {
		return fail()
	}
	required := []string{"storage.googleapis.com", "policytroubleshooter.googleapis.com"}
	checkAPIs := func() bool {
		services, err := c.readAPIs(ctx, common, required)
		if err != nil || len(services) != len(required) {
			return false
		}
		for _, s := range services {
			if s.State != observation.APIEnabled {
				return false
			}
		}
		return fresh()
	}
	if !checkAPIs() {
		return fail()
	}
	// Both bucket insertion and project bucket listing are project permissions.
	// Quota-project use is also required because the SDK sets x-goog-user-project.
	// No claim is made about future bucket/object permissions or cleanup access.
	// https://docs.cloud.google.com/storage/docs/access-control/iam-json
	var permissions []json.RawMessage
	for _, permission := range []string{"storage.buckets.create", "storage.buckets.list", "serviceusage.services.use"} {
		r := ProjectIAMRequest{Account: target.Account, Project: target.Project, Permission: permission}
		o, err := c.ObserveProjectIAM(ctx, r)
		if err != nil {
			return deploymentBucketCreationPrerequisites{}, err
		}
		if !fresh() || !o.GrantedFor(r, previous) || o.projectNumber != common.projectNumber {
			return fail()
		}
		if o.validUntil.Before(until) {
			until = o.validUntil
		}
		permissions = append(permissions, o.JSON())
	}
	var body provisionedControlBucketBody
	if json.Unmarshal(target.Body, &body) != nil {
		return fail()
	}
	absenceTarget := bucketNameInventoryTarget{Account: target.Account, Project: target.Project, ProjectNumber: common.projectNumber, Name: body.Name}
	absence, err := c.observeBucketNameAbsence(ctx, absenceTarget)
	if err != nil {
		return deploymentBucketCreationPrerequisites{}, err
	}
	if !fresh() || !absence.freshFor(absenceTarget, previous) {
		return fail()
	}
	if absence.validUntil.Before(until) {
		until = absence.validUntil
	}
	if !checkAPIs() {
		return fail()
	}
	final, _, err := c.readIdentity(ctx, common)
	if err != nil {
		return deploymentBucketCreationPrerequisites{}, err
	}
	if !fresh() || final != common {
		return fail()
	}
	document, err := json.Marshal(struct {
		Schema                 string
		Scope                  control.DeploymentOwnershipScope
		Request                provision.ControlBucketCreationRequest
		ProjectNumber          string
		RequiredEnabledAPIs    []string
		ProjectPermissions     []json.RawMessage
		Absence                json.RawMessage
		ObservedAt, ValidUntil time.Time
	}{"DeploymentBucketCreationPrerequisitesV1", a.Scope(), request, common.projectNumber, required, permissions, absence.JSON(), started, until})
	if err != nil {
		return fail()
	}
	return deploymentBucketCreationPrerequisites{a.Scope(), common.projectNumber, request, started, until, document}, nil
}
