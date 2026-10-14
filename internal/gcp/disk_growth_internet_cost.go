// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"strconv"
	"time"
)

type growthInternetBasis struct {
	sourceSHA string
	region    string
	request   PricingCatalogRequest
	end       time.Time
}

func growthInternetInputs(source *diskGrowthSource, outboundBytes int64, month, now time.Time) (growthInternetBasis, error) {
	fail := func() (growthInternetBasis, error) {
		return growthInternetBasis{}, catalogReadError(ReadFailureInvalid)
	}
	if source == nil || !source.unchanged() || outboundBytes < 0 || !iamValidUTC(now) || !iamValidUTC(month) || month.Day() != 1 || month.Hour() != 0 || month.Minute() != 0 || month.Second() != 0 || month.Nanosecond() != 0 {
		return fail()
	}
	end := month.AddDate(0, 1, 0)
	if now.Before(month) || !now.Before(end) || now.Before(source.completion.CompletedAt) {
		return fail()
	}
	region, err := plannedInternetRegion(source.plan, approvedAt(source.approval))
	if err != nil || region != source.inputs.Region {
		return fail()
	}
	files, err := json.Marshal(source.files)
	if err != nil {
		return fail()
	}
	return growthInternetBasis{backupHash(files), region, PricingCatalogRequest{Account: source.inputs.Account, Project: source.inputs.Project, Region: region, Service: pricing.ComputeCatalogService}, end}, nil
}

// Total monthly outbound bytes are priced at the maximum Premium destination
// charge. NAT processing and private transfers remain separate components.
type diskGrowthInternetCost struct {
	outboundBytes, micros  int64
	quotes                 []PricingQuote
	observedAt, validUntil time.Time
	document               []byte
}

func (v diskGrowthInternetCost) JSON() []byte { return bytes.Clone(v.document) }
func priceDiskGrowthInternet(source *diskGrowthSource, outboundBytes int64, catalog PricingCatalog, month, now time.Time) (diskGrowthInternetCost, error) {
	fail := func() (diskGrowthInternetCost, error) {
		return diskGrowthInternetCost{}, catalogReadError(ReadFailureInvalid)
	}
	basis, err := growthInternetInputs(source, outboundBytes, month, now)
	if err != nil || catalog.request != basis.request || catalog.projectNumber != source.number || !catalog.FreshAt(now) {
		return fail()
	}
	selected, err := catalog.catalog.SelectPremiumInternetDestinations(basis.region, now)
	destinations := pricing.PremiumInternetDestinations()
	if err != nil || len(selected) != len(destinations) || len(selected) == 0 {
		return fail()
	}
	until := basis.end
	if catalog.validUntil.Before(until) {
		until = catalog.validUntil
	}
	v := diskGrowthInternetCost{outboundBytes: outboundBytes, observedAt: now, validUntil: until}
	type candidate struct {
		Destination  string
		AmountMicros int64
		Quote        json.RawMessage
	}
	var candidates []candidate
	for i, q := range selected {
		quote := PricingQuote{quote: q, catalog: catalog}
		amount, err := quote.ConservativeMicros(json.Number(strconv.FormatInt(outboundBytes, 10)), "By", now)
		if err != nil || amount < 0 {
			return fail()
		}
		if amount > v.micros {
			v.micros = amount
		}
		v.quotes = append(v.quotes, quote)
		candidates = append(candidates, candidate{destinations[i], amount, quote.JSON()})
	}
	v.document, err = json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ApplyApprovalSHA256, ProjectNumber, Currency string
		Month                                                                                time.Time
		OutboundBytes, SubtotalMicros                                                        int64
		SourceRegion                                                                         string
		CompleteDeploymentEstimate                                                           bool
		Candidates                                                                           []candidate
		ObservedAt, ValidUntil                                                               time.Time
	}{"DiskGrowthInternetCostV1", basis.sourceSHA, source.approval.Scope().OperationID, source.approval.Scope().EnvelopeSHA256, source.number, "USD", month, outboundBytes, v.micros, basis.region, false, candidates, now, until})
	if err != nil || !source.unchanged() {
		return fail()
	}
	return v, nil
}
func (c *ReadClient) readDiskGrowthInternetCost(ctx context.Context, source *diskGrowthSource, outboundBytes int64, month time.Time) (diskGrowthInternetCost, error) {
	fail := func() (diskGrowthInternetCost, error) {
		return diskGrowthInternetCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	basis, err := growthInternetInputs(source, outboundBytes, month, started)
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
	result, err := priceDiskGrowthInternet(source, outboundBytes, catalog, month, now)
	finished := c.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(result.validUntil) || !source.unchanged() {
		return fail()
	}
	return result, nil
}
