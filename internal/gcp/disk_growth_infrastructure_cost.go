// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
)

// This component covers compute and disks only. It cannot satisfy the full
// deployment forecast or authorize expansion; the other cost groups, actual
// disk capacity and preceding-growth custody must be validated separately.
type diskGrowthInfrastructureCost struct {
	current                        []InfrastructureCost
	increment                      InfrastructureCost
	currentMicros, incrementMicros int64
	observedAt, validUntil         time.Time
	document                       []byte
}

func (c diskGrowthInfrastructureCost) JSON() []byte { return bytes.Clone(c.document) }

func priceDiskGrowthInfrastructure(source *diskGrowthSource, shape diskGrowthPricingShape, catalog PricingCatalog, currentGiB, newGiB int64, month, now time.Time) (diskGrowthInfrastructureCost, error) {
	fail := func() (diskGrowthInfrastructureCost, error) {
		return diskGrowthInfrastructureCost{}, catalogReadError(ReadFailureInvalid)
	}
	if source == nil || !source.unchanged() || !iamValidUTC(now) || !iamValidUTC(month) || month.Day() != 1 || month.Hour() != 0 || month.Minute() != 0 || month.Second() != 0 || month.Nanosecond() != 0 {
		return fail()
	}
	end := month.AddDate(0, 1, 0)
	if now.Before(month) || !now.Before(end) || !iamValidUTC(shape.ObservedAt) || now.Before(shape.ObservedAt) || !now.Before(shape.ValidUntil) || !catalog.FreshAt(now) || catalog.request != (PricingCatalogRequest{Account: source.inputs.Account, Project: source.inputs.Project, Region: source.inputs.Region, Service: pricing.ComputeCatalogService}) || catalog.projectNumber != source.number {
		return fail()
	}
	files, err := json.Marshal(source.files)
	if err != nil || shape.SourceSHA256 != backupHash(files) {
		return fail()
	}
	seconds := int64(end.Sub(month) / time.Second)
	usage, err := source.plan.DiskGrowthInfrastructureUsage(shape.Machine, currentGiB, newGiB, seconds, approvedAt(source.approval))
	if err != nil {
		return fail()
	}
	result := diskGrowthInfrastructureCost{observedAt: now, validUntil: end}
	for _, until := range []time.Time{shape.ValidUntil, catalog.validUntil} {
		if until.Before(result.validUntil) {
			result.validUntil = until
		}
	}
	type component struct {
		ResourceID string
		Receipt    json.RawMessage
	}
	receipts := []component{}
	for _, item := range usage.Current {
		cost, err := catalog.PriceInfrastructure(item.Usage, now)
		if err != nil || cost.micros < 0 || result.currentMicros > math.MaxInt64-cost.micros {
			return fail()
		}
		result.current = append(result.current, cost)
		result.currentMicros += cost.micros
		receipts = append(receipts, component{item.ResourceID, cost.JSON()})
	}
	result.increment, err = catalog.PriceInfrastructure(usage.Increment.Usage, now)
	if err != nil || result.increment.micros <= 0 || result.currentMicros > math.MaxInt64-result.increment.micros {
		return fail()
	}
	result.incrementMicros = result.increment.micros
	result.document, err = json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ApplyApprovalSHA256, ProjectNumber, Currency string
		Month                                                                                time.Time
		Seconds, CurrentDataGiB, NewDataGiB, CurrentMicros, IncrementMicros                  int64
		CompleteDeploymentEstimate                                                           bool
		Shape                                                                                diskGrowthPricingShape
		Current                                                                              []component
		Increment                                                                            component
		ObservedAt, ValidUntil                                                               time.Time
	}{"DiskGrowthInfrastructureCostV1", shape.SourceSHA256, source.approval.Scope().OperationID, source.approval.Scope().EnvelopeSHA256, source.number, "USD", month, seconds, currentGiB, newGiB, result.currentMicros, result.incrementMicros, false, shape, receipts, component{usage.Increment.ResourceID, result.increment.JSON()}, now, result.validUntil})
	if err != nil || !source.unchanged() {
		return fail()
	}
	return result, nil
}

func (c *ReadClient) readDiskGrowthInfrastructureCost(ctx context.Context, source *diskGrowthSource, currentGiB, newGiB int64, month time.Time) (diskGrowthInfrastructureCost, error) {
	fail := func() (diskGrowthInfrastructureCost, error) {
		return diskGrowthInfrastructureCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || source == nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	shape, err := c.readDiskGrowthPricingShape(ctx, source)
	if err != nil {
		return fail()
	}
	catalog, err := c.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: source.inputs.Account, Project: source.inputs.Project, Region: source.inputs.Region, Service: pricing.ComputeCatalogService})
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	cost, err := priceDiskGrowthInfrastructure(source, shape, catalog, currentGiB, newGiB, month, c.clock().UTC())
	now := c.clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(cost.observedAt) || !now.Before(cost.validUntil) || !source.unchanged() {
		return fail()
	}
	return cost, nil
}
