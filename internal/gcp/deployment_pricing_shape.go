// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Fresh capacity evidence for repricing an already reviewed deployment. This
// never asserts target absence, resource ownership, or permission to mutate.
type deploymentPricingShape struct {
	common                 commandContext
	planHash               string
	machine                observation.MachineType
	observedAt, validUntil time.Time
	document               []byte
}

func (s *deploymentPricingShape) JSON() []byte {
	if s == nil {
		return nil
	}
	return bytes.Clone(s.document)
}
func (v PlannedInfrastructureCost) freshPricingBasis(p provision.Plan, at time.Time) bool {
	if v.pricingShape == nil {
		// The inventory is the pricing basis as observed; its quantities
		// stay valid with the quote, not with resource-evidence freshness.
		observed := v.inventory.ObservedAt()
		return v.inventory.FreshAt(observed) && !at.Before(observed)
	}
	s := v.pricingShape
	if len(s.document) == 0 || s.planHash != v.planHash || at.Before(s.observedAt) || !at.Before(s.validUntil) || s.common.account != v.inventory.Account() || s.common.project != v.inventory.Project() || s.common.region != v.inventory.Region() || s.common.zone != v.inventory.Zone() {
		return false
	}
	if len(v.costs) > 0 && s.common.projectNumber != v.costs[0].quote.catalog.projectNumber {
		return false
	}
	_, err := p.InfrastructureUsageForShape(s.machine, 60, at)
	return err == nil
}
func (v PlannedInfrastructureCost) infrastructureUsage(p provision.Plan, seconds int64, at time.Time) ([]provision.PlannedInfrastructureUsage, error) {
	if !v.freshPricingBasis(p, at) {
		return nil, catalogReadError(ReadFailureInvalid)
	}
	if v.pricingShape != nil {
		return p.InfrastructureUsageForShape(v.pricingShape.machine, seconds, at)
	}
	if _, err := p.Review(at); err != nil {
		return nil, catalogReadError(ReadFailureInvalid)
	}
	return p.InfrastructureUsage(v.inventory, seconds, v.inventory.ObservedAt())
}
func (c *ReadClient) observeDeploymentPricingShape(ctx context.Context, p provision.Plan, original PlannedInfrastructureCost, until time.Time) (*deploymentPricingShape, error) {
	fail := func() (*deploymentPricingShape, error) { return nil, catalogReadError(ReadFailureIdentity) }
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || len(original.costs) != 4 {
		return fail()
	}
	at := c.clock().UTC()
	review, err := p.Review(at)
	if err != nil || review.Validity != "current" || original.planHash != review.DocumentSHA256 || !at.Before(until) {
		return fail()
	}
	expected := commandContext{account: review.Account, project: review.Project, region: original.inventory.Region(), zone: original.inventory.Zone()}
	common, _, err := c.readIdentity(ctx, expected)
	if err != nil || common.projectNumber != original.costs[0].quote.catalog.projectNumber {
		return fail()
	}
	var selected observation.MachineType
	for pass := 0; pass < 2; pass++ {
		machines, err := c.readMachineTypes(ctx, common)
		if err != nil {
			return nil, err
		}
		count := 0
		var current observation.MachineType
		for _, m := range machines {
			if _, err := p.InfrastructureUsageForShape(m, 60, c.clock().UTC()); err == nil {
				count++
				current = m
			}
		}
		if count != 1 || (pass > 0 && current != selected) {
			return fail()
		}
		selected = current
	}
	after, _, err := c.readIdentity(ctx, expected)
	now := c.clock().UTC()
	if err != nil || after != common || now.Before(at) || !now.Before(until) || ctx.Err() != nil {
		return fail()
	}
	raw, err := json.Marshal(struct {
		Schema, PlanSHA256, Account, Project, ProjectNumber, Region, Zone string
		Machine                                                           observation.MachineType
		ObservedAt, ValidUntil                                            time.Time
	}{"DeploymentPricingShapeV1", review.DocumentSHA256, common.account, common.project, common.projectNumber, common.region, common.zone, selected, at, until})
	if err != nil {
		return fail()
	}
	return &deploymentPricingShape{common, review.DocumentSHA256, selected, at, until, raw}, nil
}
