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
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type growthStorageBasis struct {
	sourceSHA string
	profiles  []provision.BucketStorageProfile
	requests  []PricingCatalogRequest
	end       time.Time
}

// Each bucket has explicit disjoint billed-state quantities. These assumptions
// do not prove inventory, retention-tail coverage or future backup growth.
func growthStorageInputs(source *diskGrowthSource, usage map[string]pricing.RegionalStandardStorageUsage, month, now time.Time) (growthStorageBasis, error) {
	fail := func() (growthStorageBasis, error) { return growthStorageBasis{}, catalogReadError(ReadFailureInvalid) }
	if source == nil || !source.unchanged() || !iamValidUTC(now) || !iamValidUTC(month) || month.Day() != 1 || month.Hour() != 0 || month.Minute() != 0 || month.Second() != 0 || month.Nanosecond() != 0 {
		return fail()
	}
	end := month.AddDate(0, 1, 0)
	if now.Before(month) || !now.Before(end) || now.Before(source.completion.CompletedAt) {
		return fail()
	}
	profiles, err := source.plan.StorageProfiles(approvedAt(source.approval))
	if err != nil || len(profiles) == 0 || len(usage) != len(profiles) {
		return fail()
	}
	basis := growthStorageBasis{end: end}
	seen := map[string]bool{}
	for _, p := range profiles {
		checked, err := plannedStorageProfile(source.plan, p.ResourceID, approvedAt(source.approval))
		u, ok := usage[p.ResourceID]
		if err != nil || checked != p || seen[p.ResourceID] || p.Project != source.inputs.Project || !ok || u.Seconds != int64(end.Sub(month)/time.Second) {
			return fail()
		}
		if _, _, err := u.BaseQuantity(pricing.RegionalStandardCapacity); err != nil {
			return fail()
		}
		seen[p.ResourceID] = true
		basis.profiles = append(basis.profiles, p)
		r := PricingCatalogRequest{Account: source.inputs.Account, Project: p.Project, Region: p.Location, Service: pricing.StorageCatalogService}
		duplicate := false
		for _, old := range basis.requests {
			if old == r {
				duplicate = true
			}
		}
		if !duplicate {
			basis.requests = append(basis.requests, r)
		}
	}
	files, err := json.Marshal(source.files)
	if err != nil {
		return fail()
	}
	basis.sourceSHA = backupHash(files)
	return basis, nil
}

type diskGrowthStorageCost struct {
	costs                  []RegionalStandardStorageCost
	micros                 int64
	observedAt, validUntil time.Time
	document               []byte
}

func (v diskGrowthStorageCost) JSON() []byte { return bytes.Clone(v.document) }
func priceDiskGrowthStorage(source *diskGrowthSource, usage map[string]pricing.RegionalStandardStorageUsage, catalogs map[PricingCatalogRequest]PricingCatalog, month, now time.Time) (diskGrowthStorageCost, error) {
	fail := func() (diskGrowthStorageCost, error) {
		return diskGrowthStorageCost{}, catalogReadError(ReadFailureInvalid)
	}
	basis, err := growthStorageInputs(source, usage, month, now)
	if err != nil || len(catalogs) != len(basis.requests) {
		return fail()
	}
	v := diskGrowthStorageCost{observedAt: now, validUntil: basis.end}
	for _, r := range basis.requests {
		c, ok := catalogs[r]
		if !ok || c.request != r || c.projectNumber != source.number || !c.FreshAt(now) {
			return fail()
		}
		if c.validUntil.Before(v.validUntil) {
			v.validUntil = c.validUntil
		}
	}
	type component struct {
		Profile provision.BucketStorageProfile
		Cost    json.RawMessage
	}
	var parts []component
	for _, p := range basis.profiles {
		c := catalogs[PricingCatalogRequest{Account: source.inputs.Account, Project: p.Project, Region: p.Location, Service: pricing.StorageCatalogService}]
		cost, err := c.PriceRegionalStandardStorage(usage[p.ResourceID], now)
		if err != nil {
			return fail()
		}
		amount, err := cost.Micros(now)
		if err != nil || amount < 0 || v.micros > math.MaxInt64-amount {
			return fail()
		}
		v.micros += amount
		v.costs = append(v.costs, cost)
		parts = append(parts, component{p, cost.JSON()})
	}
	v.document, err = json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ApplyApprovalSHA256, ProjectNumber, Currency string
		Month                                                                                time.Time
		SubtotalMicros                                                                       int64
		CompleteDeploymentEstimate                                                           bool
		Components                                                                           []component
		ObservedAt, ValidUntil                                                               time.Time
	}{"DiskGrowthStorageCostV1", basis.sourceSHA, source.approval.Scope().OperationID, source.approval.Scope().EnvelopeSHA256, source.number, "USD", month, v.micros, false, parts, now, v.validUntil})
	if err != nil || !source.unchanged() {
		return fail()
	}
	return v, nil
}
func (c *ReadClient) readDiskGrowthStorageCost(ctx context.Context, source *diskGrowthSource, usage map[string]pricing.RegionalStandardStorageUsage, month time.Time) (diskGrowthStorageCost, error) {
	fail := func() (diskGrowthStorageCost, error) {
		return diskGrowthStorageCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	basis, err := growthStorageInputs(source, usage, month, started)
	if err != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, c.pricingLifetime())
	defer cancel()
	catalogs, err := c.observePricingCatalogs(ctx, basis.requests)
	if err != nil {
		return fail()
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(started) {
		return fail()
	}
	result, err := priceDiskGrowthStorage(source, usage, catalogs, month, now)
	finished := c.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(result.validUntil) || !source.unchanged() {
		return fail()
	}
	return result, nil
}
