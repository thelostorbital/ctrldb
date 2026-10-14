// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"math"
	"time"
)

type growthArchiveBasis struct {
	sourceSHA string
	profile   provision.BucketStorageProfile
	request   PricingCatalogRequest
	end       time.Time
}

func growthArchiveInputs(source *diskGrowthSource, usage pricing.RegionalArchiveUsage, month, now time.Time) (growthArchiveBasis, error) {
	fail := func() (growthArchiveBasis, error) {
		return growthArchiveBasis{}, catalogReadError(ReadFailureInvalid)
	}
	if source == nil || !source.unchanged() || usage.Seconds <= 0 || !iamValidUTC(now) || !iamValidUTC(month) || month.Day() != 1 || month.Hour() != 0 || month.Minute() != 0 || month.Second() != 0 || month.Nanosecond() != 0 {
		return fail()
	}
	end := month.AddDate(0, 1, 0)
	if now.Before(month) || !now.Before(end) || now.Before(source.completion.CompletedAt) {
		return fail()
	}
	if usage.Seconds != int64(end.Sub(month)/time.Second) {
		return fail()
	}
	if _, _, err := usage.BaseQuantity(pricing.RegionalArchiveCapacity); err != nil {
		return fail()
	}
	at := approvedAt(source.approval)
	audit, err := source.plan.AuditBucketRequest(at)
	if err != nil || audit.RetentionAfterOwnership.ArchiveAfterDays <= 0 {
		return fail()
	}
	profile, err := plannedStorageProfile(source.plan, "audit", at)
	if err != nil || profile.Project != source.inputs.Project {
		return fail()
	}
	files, err := json.Marshal(source.files)
	if err != nil {
		return fail()
	}
	return growthArchiveBasis{backupHash(files), profile, PricingCatalogRequest{Account: source.inputs.Account, Project: source.inputs.Project, Region: profile.Location, Service: pricing.StorageCatalogService}, end}, nil
}

// Explicit Archive billed states, operations, retrieval and early-delete cohort
// charges do not prove actual lifecycle transitions or retained inventory.
type diskGrowthArchiveCost struct {
	usage                  pricing.RegionalArchiveUsage
	micros                 int64
	quotes                 []PricingQuote
	observedAt, validUntil time.Time
	document               []byte
}

func (v diskGrowthArchiveCost) JSON() []byte { return bytes.Clone(v.document) }
func priceDiskGrowthArchive(source *diskGrowthSource, usage pricing.RegionalArchiveUsage, catalog PricingCatalog, month, now time.Time) (diskGrowthArchiveCost, error) {
	fail := func() (diskGrowthArchiveCost, error) {
		return diskGrowthArchiveCost{}, catalogReadError(ReadFailureInvalid)
	}
	basis, err := growthArchiveInputs(source, usage, month, now)
	if err != nil || catalog.request != basis.request || catalog.projectNumber != source.number || !catalog.FreshAt(now) {
		return fail()
	}
	until := basis.end
	if catalog.validUntil.Before(until) {
		until = catalog.validUntil
	}
	v := diskGrowthArchiveCost{usage: usage, observedAt: now, validUntil: until}
	type component struct {
		Product      pricing.RegionalArchiveProduct
		Quantity     json.Number
		Unit         string
		AmountMicros int64
		Quote        json.RawMessage
	}
	var components []component
	for _, product := range []pricing.RegionalArchiveProduct{pricing.RegionalArchiveCapacity, pricing.RegionalArchiveClassA, pricing.RegionalArchiveClassB, pricing.RegionalArchiveRetrieval, pricing.RegionalArchiveEarlyDelete} {
		quantity, unit, err := usage.BaseQuantity(product)
		if err != nil {
			return fail()
		}
		selected, err := catalog.catalog.SelectRegionalArchiveStorage(product, basis.profile.Location, now)
		if err != nil {
			return fail()
		}
		quote := PricingQuote{quote: selected, catalog: catalog}
		amount, err := quote.ConservativeMicros(quantity, unit, now)
		if err != nil || amount < 0 || v.micros > math.MaxInt64-amount {
			return fail()
		}
		v.micros += amount
		v.quotes = append(v.quotes, quote)
		components = append(components, component{product, quantity, unit, amount, quote.JSON()})
	}
	v.document, err = json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ApplyApprovalSHA256, ProjectNumber, Currency string
		Month                                                                                time.Time
		Usage                                                                                pricing.RegionalArchiveUsage
		SubtotalMicros                                                                       int64
		Profile                                                                              provision.BucketStorageProfile
		CompleteDeploymentEstimate                                                           bool
		Components                                                                           []component
		ObservedAt, ValidUntil                                                               time.Time
	}{"DiskGrowthArchiveCostV1", basis.sourceSHA, source.approval.Scope().OperationID, source.approval.Scope().EnvelopeSHA256, source.number, "USD", month, usage, v.micros, basis.profile, false, components, now, until})
	if err != nil || !source.unchanged() {
		return fail()
	}
	return v, nil
}
func (c *ReadClient) readDiskGrowthArchiveCost(ctx context.Context, source *diskGrowthSource, usage pricing.RegionalArchiveUsage, month time.Time) (diskGrowthArchiveCost, error) {
	fail := func() (diskGrowthArchiveCost, error) {
		return diskGrowthArchiveCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	basis, err := growthArchiveInputs(source, usage, month, started)
	if err != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, c.pricingLifetime())
	defer cancel()
	catalog, err := c.ObservePricingCatalog(ctx, basis.request)
	if err != nil {
		return fail()
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(started) {
		return fail()
	}
	result, err := priceDiskGrowthArchive(source, usage, catalog, month, now)
	finished := c.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(result.validUntil) || !source.unchanged() {
		return fail()
	}
	return result, nil
}
