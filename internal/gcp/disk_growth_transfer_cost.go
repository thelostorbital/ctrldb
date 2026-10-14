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
	"strconv"
	"time"
)

type growthTransferUsage struct {
	Seconds, InterzoneBytes int64
	Routes                  []provision.ComputeTransferRoute
}

type growthTransferBasis struct {
	sourceSHA string
	forecast  provision.ComputeTransferForecast
	request   PricingCatalogRequest
	end       time.Time
}

func growthTransferInputs(source *diskGrowthSource, usage growthTransferUsage, month, now time.Time) (growthTransferBasis, error) {
	fail := func() (growthTransferBasis, error) {
		return growthTransferBasis{}, catalogReadError(ReadFailureInvalid)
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
	at := approvedAt(source.approval)
	review, err := source.plan.Review(at)
	if err != nil || review.Validity != "current" {
		return fail()
	}
	raw, err := json.Marshal(struct {
		Schema         string                           `json:"schema"`
		PlanSHA256     string                           `json:"planSha256"`
		Seconds        int64                            `json:"seconds"`
		InterzoneBytes int64                            `json:"interzoneBytes"`
		Routes         []provision.ComputeTransferRoute `json:"routes"`
	}{"ComputeTransferForecastV1", review.DocumentSHA256, usage.Seconds, usage.InterzoneBytes, usage.Routes})
	if err != nil {
		return fail()
	}
	forecast, err := provision.ParseComputeTransferForecast(raw, source.plan, at)
	if err != nil || forecast.Region() != source.inputs.Region {
		return fail()
	}
	files, err := json.Marshal(source.files)
	if err != nil {
		return fail()
	}
	return growthTransferBasis{backupHash(files), forecast, PricingCatalogRequest{Account: source.inputs.Account, Project: source.inputs.Project, Region: forecast.Region(), Service: pricing.ComputeCatalogService}, end}, nil
}

// These monthly traffic assumptions include both directed regional endpoint
// charges. They do not prove routing eligibility or complete traffic coverage.
type diskGrowthTransferCost struct {
	forecast               provision.ComputeTransferForecast
	micros                 int64
	quotes                 []PricingQuote
	observedAt, validUntil time.Time
	document               []byte
}

func (v diskGrowthTransferCost) JSON() []byte { return bytes.Clone(v.document) }
func priceDiskGrowthTransfer(source *diskGrowthSource, usage growthTransferUsage, catalog PricingCatalog, month, now time.Time) (diskGrowthTransferCost, error) {
	fail := func() (diskGrowthTransferCost, error) {
		return diskGrowthTransferCost{}, catalogReadError(ReadFailureInvalid)
	}
	basis, err := growthTransferInputs(source, usage, month, now)
	if err != nil || catalog.request != basis.request || catalog.projectNumber != source.number || !catalog.FreshAt(now) {
		return fail()
	}
	until := basis.end
	if catalog.validUntil.Before(until) {
		until = catalog.validUntil
	}
	v := diskGrowthTransferCost{forecast: basis.forecast, observedAt: now, validUntil: until}
	type component struct {
		Source      string          `json:"sourceRegion"`
		Destination string          `json:"destinationRegion"`
		Charge      string          `json:"charge"`
		Bytes       int64           `json:"bytes"`
		Micros      int64           `json:"amountMicros"`
		Quote       json.RawMessage `json:"quote"`
	}
	var components []component
	add := func(source, destination, charge string, count int64, selected pricing.CatalogQuote) bool {
		q := PricingQuote{quote: selected, catalog: catalog}
		amount, err := q.ConservativeMicros(json.Number(strconv.FormatInt(count, 10)), "By", now)
		if err != nil || amount < 0 || v.micros > math.MaxInt64-amount {
			return false
		}
		v.micros += amount
		v.quotes = append(v.quotes, q)
		components = append(components, component{source, destination, charge, count, amount, q.JSON()})
		return true
	}
	interzone, err := catalog.catalog.SelectComputeInterzone(basis.forecast.Region(), now)
	if err != nil || !add(basis.forecast.Region(), basis.forecast.Region(), "interzone-outbound", basis.forecast.InterzoneBytes(), interzone) {
		return fail()
	}
	for _, route := range basis.forecast.Routes() {
		pair, err := catalog.catalog.SelectRegionalComputeTransfer(route.Source, route.Destination, now)
		if err != nil || !add(route.Source, route.Destination, "regional-outbound", route.Bytes, pair.Outbound) || !add(route.Source, route.Destination, "regional-inbound", route.Bytes, pair.Inbound) {
			return fail()
		}
	}
	v.document, err = json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ApplyApprovalSHA256, ProjectNumber, Currency string
		Month                                                                                time.Time
		Forecast                                                                             json.RawMessage
		SubtotalMicros                                                                       int64
		CompleteDeploymentEstimate                                                           bool
		Components                                                                           []component
		ObservedAt, ValidUntil                                                               time.Time
	}{"DiskGrowthTransferCostV1", basis.sourceSHA, source.approval.Scope().OperationID, source.approval.Scope().EnvelopeSHA256, source.number, "USD", month, basis.forecast.JSON(), v.micros, false, components, now, until})
	if err != nil || !source.unchanged() {
		return fail()
	}
	return v, nil
}
func (c *ReadClient) readDiskGrowthTransferCost(ctx context.Context, source *diskGrowthSource, usage growthTransferUsage, month time.Time) (diskGrowthTransferCost, error) {
	fail := func() (diskGrowthTransferCost, error) {
		return diskGrowthTransferCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	basis, err := growthTransferInputs(source, usage, month, started)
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
	result, err := priceDiskGrowthTransfer(source, usage, catalog, month, now)
	finished := c.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(result.validUntil) || !source.unchanged() {
		return fail()
	}
	return result, nil
}
