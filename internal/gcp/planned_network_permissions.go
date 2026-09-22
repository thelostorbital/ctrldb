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

// PlannedNetworkPermissions proves only the reviewed network insertion's IAM
// prerequisite. It grants no approval, creation custody, or cleanup authority.
type PlannedNetworkPermissions struct {
	planHash, projectNumber string
	observedAt, validUntil  time.Time
	decision                diskLabelIAMWire
	document                []byte
}

func (p PlannedNetworkPermissions) JSON() []byte          { return bytes.Clone(p.document) }
func (p PlannedNetworkPermissions) ValidUntil() time.Time { return p.validUntil }
func (p PlannedNetworkPermissions) ProjectNumber() string { return p.projectNumber }
func (p PlannedNetworkPermissions) FreshFor(plan provision.Plan, at time.Time) bool {
	r, err := plan.Review(at)
	return err == nil && r.Validity == "current" && r.DocumentSHA256 == p.planHash && p.projectNumber != "" && len(p.document) != 0 && !at.Before(p.observedAt) && at.Before(p.validUntil) && p.decision.Decision.granted()
}

// ObservePlannedNetworkPermissions owns both absence observations. For this
// closed insertion profile, no child policy or direct Resource Manager tags
// exist; the new network inherits its parent's policies and tags. The exact
// future-network condition attributes come from Compute insertion audit
// authorizationInfo, including its legacy service/type spellings. Never replace
// those attributes with a project context or use this path for an existing child.
// https://docs.cloud.google.com/iam/docs/resource-hierarchy-access-control
// https://docs.cloud.google.com/iam/docs/deny-overview
// https://docs.cloud.google.com/resource-manager/docs/tags/tags-overview
func (c *ReadClient) ObservePlannedNetworkPermissions(ctx context.Context, plan provision.Plan) (PlannedNetworkPermissions, error) {
	fail := func() (PlannedNetworkPermissions, error) {
		return PlannedNetworkPermissions{}, &ReadError{kind: ReadFailureIdentity, source: "planned network permissions"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	review, err := plan.Review(started)
	if err != nil || started.IsZero() || review.Validity != "current" {
		return fail()
	}
	requests, err := plan.NetworkRequests(started)
	if err != nil {
		return fail()
	}
	var target networkCreateIAMTarget
	for _, r := range requests {
		if r.ResourceID != "network" {
			continue
		}
		var body struct {
			Name        string `json:"name"`
			Description string `json:"description,omitempty"`
			Auto        bool   `json:"autoCreateSubnetworks"`
			Routing     struct {
				Mode string `json:"routingMode"`
			} `json:"routingConfig"`
			MTU int `json:"mtu"`
		}
		if target.Name != "" || r.Collection != "networks" || r.Project != review.Project || r.Region != "" || decodeProviderJSON(r.Body, &body, false) != nil || !backupAuditExactJSON(r.Body, "name description autoCreateSubnetworks routingConfig routingMode mtu") || body.Auto || body.Routing.Mode != "REGIONAL" || body.MTU != 1460 {
			return fail()
		}
		target = networkCreateIAMTarget{review.Account, r.Project, body.Name}
	}
	if !target.valid() {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	accept := func(limit time.Time) bool {
		if limit.Before(until) {
			until = limit
		}
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return false
		}
		previous = now
		return true
	}
	common, _, err := c.readIdentity(ctx, commandContext{account: review.Account, project: review.Project})
	if err != nil || !accept(until) {
		return fail()
	}
	absence, err := c.ObservePlannedNetworkAbsence(ctx, plan)
	if err != nil || absence.projectNumber != common.projectNumber || !accept(absence.validUntil) {
		return fail()
	}
	decision, err := c.readNetworkCreateIAM(ctx, common, target, until)
	if err != nil || !decision.Decision.granted() || !accept(until) {
		return fail()
	}
	current, err := c.ObservePlannedNetworkAbsence(ctx, plan)
	if err != nil || current.projectNumber != common.projectNumber || !accept(current.validUntil) {
		return fail()
	}
	identity, _, err := c.readIdentity(ctx, common)
	if err != nil || identity != common || !accept(until) {
		return fail()
	}
	document, err := json.Marshal(struct {
		Schema, PlanSHA256, ProjectNumber string
		ObservedAt, ValidUntil            time.Time
		CreationContext                   diskLabelIAMWire
		FirstAbsence                      json.RawMessage
		FinalAbsence                      json.RawMessage
	}{"PlannedNetworkPermissionsV2", review.DocumentSHA256, common.projectNumber, started, until, decision, absence.JSON(), current.JSON()})
	if err != nil || !accept(until) {
		return fail()
	}
	return PlannedNetworkPermissions{review.DocumentSHA256, common.projectNumber, started, until, decision, document}, nil
}
