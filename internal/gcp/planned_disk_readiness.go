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

// PlannedDiskReadiness combines fresh read-only prerequisites for one reviewed
// disk. It provides no approval, creation custody, or cleanup authority.
type PlannedDiskReadiness struct {
	permissions            PlannedDiskPermissions
	source                 PlannedBootSource
	planHash, resourceID   string
	observedAt, validUntil time.Time
	document               []byte
}

func (r PlannedDiskReadiness) ProjectNumber() string { return r.permissions.creation.projectNumber }
func (r PlannedDiskReadiness) JSON() []byte          { return bytes.Clone(r.document) }
func (r PlannedDiskReadiness) ValidUntil() time.Time { return r.validUntil }
func (r PlannedDiskReadiness) FreshFor(plan provision.Plan, id string, at time.Time) bool {
	review, err := plan.Review(at)
	if err != nil || review.DocumentSHA256 != r.planHash || id != r.resourceID || len(r.document) == 0 || at.Before(r.observedAt) || !at.Before(r.validUntil) || !r.permissions.FreshFor(plan, id, at) {
		return false
	}
	request, err := plan.DiskRequest(id, at)
	return err == nil && (request.ExpectedImage == nil || r.source.FreshFor(plan, at))
}

// ObservePlannedDiskReadiness obtains its own typed evidence, never caller-supplied
// receipts. The original deadline bounds the entire sequence and every input.
// The boot image is independently reread after permission checks. Permission
// observation itself refreshes disk absence after the effective IAM matrix.
func (c *ReadClient) ObservePlannedDiskReadiness(ctx context.Context, plan provision.Plan, id string) (PlannedDiskReadiness, error) {
	fail := func() (PlannedDiskReadiness, error) {
		return PlannedDiskReadiness{}, &ReadError{kind: ReadFailureIdentity, source: "planned disk readiness"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	request, err := plan.DiskRequest(id, started)
	if err != nil || started.IsZero() {
		return fail()
	}
	review, err := plan.Review(started)
	if err != nil {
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
	common, _, err := c.readIdentity(ctx, commandContext{account: review.Account, project: request.Project, zone: request.Zone})
	if err != nil || !accept(until) {
		return fail()
	}
	absence, err := c.ObservePlannedDiskAbsence(ctx, plan, id)
	if err != nil || !accept(absence.validUntil) {
		return fail()
	}
	var source PlannedBootSource
	if request.ExpectedImage != nil {
		source, err = c.RevalidatePlannedBootSource(ctx, plan)
		if err != nil || !accept(source.validUntil) {
			return fail()
		}
	}
	permissions, err := c.ObservePlannedDiskPermissions(ctx, plan, id, absence, source)
	if err != nil || !accept(permissions.validUntil) {
		return fail()
	}
	if request.ExpectedImage != nil {
		source, err = c.RevalidatePlannedBootSource(ctx, plan)
		if err != nil || !accept(source.validUntil) {
			return fail()
		}
	}
	current, _, err := c.readIdentity(ctx, common)
	if err != nil || current != common || permissions.creation.projectNumber != common.projectNumber || !accept(until) {
		return fail()
	}
	var sourceJSON json.RawMessage
	if request.ExpectedImage != nil {
		sourceJSON = source.source.JSON()
	}
	document, err := json.Marshal(struct {
		Schema, PlanSHA256, ResourceID, ProjectNumber string
		ObservedAt, ValidUntil                        time.Time
		Permissions                                   json.RawMessage
		BootSource                                    json.RawMessage `json:",omitempty"`
	}{"PlannedDiskReadinessV1", review.DocumentSHA256, id, common.projectNumber, started, until, permissions.JSON(), sourceJSON})
	if err != nil || !accept(until) {
		return fail()
	}
	result := PlannedDiskReadiness{permissions, source, review.DocumentSHA256, id, started, until, document}
	if !result.FreshFor(plan, id, previous) {
		return fail()
	}
	return result, nil
}
