// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"strconv"
	"time"
)

type growthCopyBasis struct {
	sourceSHA string
	home, dr  provision.BucketStorageProfile
	request   PricingCatalogRequest
	end       time.Time
}

func growthCopyInputs(source *diskGrowthSource, transferredBytes int64, month, now time.Time) (growthCopyBasis, error) {
	fail := func() (growthCopyBasis, error) { return growthCopyBasis{}, catalogReadError(ReadFailureInvalid) }
	if source == nil || !source.unchanged() || transferredBytes < 0 || !iamValidUTC(now) || !iamValidUTC(month) || month.Day() != 1 || month.Hour() != 0 || month.Minute() != 0 || month.Second() != 0 || month.Nanosecond() != 0 {
		return fail()
	}
	end := month.AddDate(0, 1, 0)
	if now.Before(month) || !now.Before(end) || now.Before(source.completion.CompletedAt) {
		return fail()
	}
	home, dr, err := plannedStorageCopyProfiles(source.plan, approvedAt(source.approval))
	if err != nil || home.Project != source.inputs.Project {
		return fail()
	}
	files, err := json.Marshal(source.files)
	if err != nil {
		return fail()
	}
	return growthCopyBasis{backupHash(files), home, dr, PricingCatalogRequest{Account: source.inputs.Account, Project: home.Project, Region: home.Location, Service: pricing.StorageCatalogService}, end}, nil
}

// This is total forecast copy traffic for the month, not a byte-per-second
// rate. Source/destination operations and retained copies are priced separately.
type diskGrowthCopyCost struct {
	transferredBytes, micros int64
	quote                    PricingQuote
	observedAt, validUntil   time.Time
	document                 []byte
}

func (v diskGrowthCopyCost) JSON() []byte { return bytes.Clone(v.document) }
func priceDiskGrowthCopy(source *diskGrowthSource, transferredBytes int64, catalog PricingCatalog, month, now time.Time) (diskGrowthCopyCost, error) {
	fail := func() (diskGrowthCopyCost, error) { return diskGrowthCopyCost{}, catalogReadError(ReadFailureInvalid) }
	basis, err := growthCopyInputs(source, transferredBytes, month, now)
	if err != nil || catalog.request != basis.request || catalog.projectNumber != source.number || !catalog.FreshAt(now) {
		return fail()
	}
	selected, err := catalog.catalog.SelectRegionalStorageCopy(basis.home.Location, basis.dr.Location, now)
	if err != nil {
		return fail()
	}
	quote := PricingQuote{quote: selected, catalog: catalog}
	amount, err := quote.ConservativeMicros(json.Number(strconv.FormatInt(transferredBytes, 10)), "By", now)
	if err != nil || amount < 0 {
		return fail()
	}
	until := basis.end
	if catalog.validUntil.Before(until) {
		until = catalog.validUntil
	}
	v := diskGrowthCopyCost{transferredBytes: transferredBytes, micros: amount, quote: quote, observedAt: now, validUntil: until}
	v.document, err = json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ApplyApprovalSHA256, ProjectNumber, Currency string
		Month                                                                                time.Time
		TransferredBytes, SubtotalMicros                                                     int64
		Home, DR                                                                             provision.BucketStorageProfile
		CompleteDeploymentEstimate                                                           bool
		Quote                                                                                json.RawMessage
		ObservedAt, ValidUntil                                                               time.Time
	}{"DiskGrowthCopyCostV1", basis.sourceSHA, source.approval.Scope().OperationID, source.approval.Scope().EnvelopeSHA256, source.number, "USD", month, transferredBytes, amount, basis.home, basis.dr, false, quote.JSON(), now, until})
	if err != nil || !source.unchanged() {
		return fail()
	}
	return v, nil
}
func (c *ReadClient) readDiskGrowthCopyCost(ctx context.Context, source *diskGrowthSource, transferredBytes int64, month time.Time) (diskGrowthCopyCost, error) {
	fail := func() (diskGrowthCopyCost, error) { return diskGrowthCopyCost{}, catalogReadError(ReadFailureInvalid) }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	basis, err := growthCopyInputs(source, transferredBytes, month, started)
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
	result, err := priceDiskGrowthCopy(source, transferredBytes, catalog, month, now)
	finished := c.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(result.validUntil) || !source.unchanged() {
		return fail()
	}
	return result, nil
}
