// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/bootreview"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"time"
)

// PlannedBootSource is fresh provider evidence bound to one complete plan.
// It conveys neither operator approval nor disk creation permission.
type PlannedBootSource struct {
	source                 PublicBootSource
	planHash               string
	observedAt, validUntil time.Time
}

func (p PlannedBootSource) FreshFor(plan provision.Plan, at time.Time) bool {
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" || p.planHash == "" || review.DocumentSHA256 != p.planHash || at.Before(p.observedAt) || !at.Before(p.validUntil) {
		return false
	}
	request, _, err := plan.PublicSourceInputs(at)
	return err == nil && p.source.FreshFor(request, at)
}

// RevalidatePlannedBootSource rereads the provider before comparing with the
// exact saved plan. Expired plans cannot initiate reads or gain a new lifetime.
func (c *ReadClient) RevalidatePlannedBootSource(ctx context.Context, plan provision.Plan) (PlannedBootSource, error) {
	fail := func() (PlannedBootSource, error) {
		return PlannedBootSource{}, &ReadError{kind: ReadFailureIdentity, source: "planned public boot source"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	request, saved, err := plan.PublicSourceInputs(started)
	if err != nil {
		return fail()
	}
	review, err := plan.Review(started)
	if err != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, review.ExpiresAt.Sub(started))
	defer cancel()
	source, err := c.ObservePublicBootSource(ctx, request)
	if err != nil {
		return PlannedBootSource{}, err
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(review.ExpiresAt) || !source.FreshFor(request, finished) || bootreview.MatchPublicSource(saved, source.JSON(), request, review.CreatedAt, finished) != nil {
		return fail()
	}
	until := source.validUntil
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	return PlannedBootSource{source, review.DocumentSHA256, started, until}, nil
}
