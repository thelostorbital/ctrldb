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

// PlannedBootMetadata binds fresh project and zonal inheritance observations to
// one reviewed plan. It is not an atomic metadata fence or VM dispatch approval.
type PlannedBootMetadata struct {
	planHash               string
	evidence               BootMetadataEvidence
	observedAt, validUntil time.Time
	document               []byte
}

func (p PlannedBootMetadata) JSON() []byte { return bytes.Clone(p.document) }
func (p PlannedBootMetadata) FreshFor(plan provision.Plan, at time.Time) bool {
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" || p.planHash == "" || review.DocumentSHA256 != p.planHash || at.Before(p.observedAt) || !at.Before(p.validUntil) {
		return false
	}
	expected, err := plan.BootMetadataInputs(at)
	return err == nil && p.evidence.SHA256() == expected.SHA256 && p.evidence.FreshFor(expected.Account, expected.Project, expected.Zone, at)
}

// RevalidatePlannedBootMetadata refuses changed fingerprints even when the new
// metadata still passes the safe-key filter. The operator must review that
// change. No expired review can obtain fresh evidence or a longer lifetime.
func (c *ReadClient) RevalidatePlannedBootMetadata(ctx context.Context, plan provision.Plan) (PlannedBootMetadata, error) {
	fail := func() (PlannedBootMetadata, error) {
		return PlannedBootMetadata{}, &ReadError{kind: ReadFailureIdentity, source: "planned boot metadata"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	expected, err := plan.BootMetadataInputs(started)
	if err != nil {
		return fail()
	}
	review, err := plan.Review(started)
	if err != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, review.ExpiresAt.Sub(started))
	defer cancel()
	observed, err := c.ObserveBootMetadata(ctx, expected.Account, expected.Project, expected.Zone)
	if err != nil {
		return PlannedBootMetadata{}, err
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(review.ExpiresAt) || !observed.FreshFor(expected.Account, expected.Project, expected.Zone, finished) || observed.SHA256() != expected.SHA256 {
		return fail()
	}
	until := observed.validUntil
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	raw, err := json.Marshal(struct {
		Schema, PlanSHA256     string
		ObservedAt, ValidUntil time.Time
		Metadata               json.RawMessage
	}{"PlannedBootMetadataV1", review.DocumentSHA256, started, until, observed.JSON()})
	if err != nil {
		return fail()
	}
	return PlannedBootMetadata{review.DocumentSHA256, observed, started, until, raw}, nil
}
