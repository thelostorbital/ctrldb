// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// PlannedComputeTransferCost prices explicit private VM traffic, including both
// regional endpoint charges. Routing, actual usage and spending admission are
// not established by this forecast.
type PlannedComputeTransferCost struct {
	forecast               []byte
	seconds                int64
	quotes                 []PricingQuote
	micros                 int64
	observedAt, validUntil time.Time
	document               []byte
}

func (v PlannedComputeTransferCost) JSON() []byte { return bytes.Clone(v.document) }
func (v PlannedComputeTransferCost) FreshFor(p provision.Plan, f provision.ComputeTransferForecast, seconds int64, at time.Time) bool {
	if !f.ForPlan(p, seconds, at) || seconds != v.seconds || !bytes.Equal(v.forecast, f.JSON()) || len(v.document) == 0 || len(v.quotes) != 1+2*len(f.Routes()) || at.Before(v.observedAt) || !at.Before(v.validUntil) {
		return false
	}
	for _, q := range v.quotes {
		if !q.FreshAt(at) {
			return false
		}
	}
	return true
}
func (v PlannedComputeTransferCost) Micros(p provision.Plan, f provision.ComputeTransferForecast, seconds int64, at time.Time) (int64, error) {
	if !v.FreshFor(p, f, seconds, at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return v.micros, nil
}
func (c PricingCatalog) PricePlannedComputeTransfer(p provision.Plan, f provision.ComputeTransferForecast, seconds int64, at time.Time) (PlannedComputeTransferCost, error) {
	fail := func() (PlannedComputeTransferCost, error) {
		return PlannedComputeTransferCost{}, catalogReadError(ReadFailureInvalid)
	}
	r, err := p.Review(at)
	if err != nil || !f.ForPlan(p, seconds, at) || !c.FreshAt(at) || c.request != (PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: f.Region(), Service: pricing.ComputeCatalogService}) {
		return fail()
	}
	v := PlannedComputeTransferCost{forecast: f.JSON(), seconds: seconds, observedAt: at, validUntil: c.validUntil}
	if r.ExpiresAt.Before(v.validUntil) {
		v.validUntil = r.ExpiresAt
	}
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
		q := PricingQuote{quote: selected, catalog: c}
		amount, err := q.ConservativeMicros(json.Number(strconv.FormatInt(count, 10)), "By", at)
		if err != nil || amount < 0 || v.micros > math.MaxInt64-amount {
			return false
		}
		v.micros += amount
		v.quotes = append(v.quotes, q)
		components = append(components, component{source, destination, charge, count, amount, q.JSON()})
		return true
	}
	interzone, err := c.catalog.SelectComputeInterzone(f.Region(), at)
	if err != nil || !add(f.Region(), f.Region(), "interzone-outbound", f.InterzoneBytes(), interzone) {
		return fail()
	}
	for _, route := range f.Routes() {
		pair, err := c.catalog.SelectRegionalComputeTransfer(route.Source, route.Destination, at)
		if err != nil || !add(route.Source, route.Destination, "regional-outbound", route.Bytes, pair.Outbound) || !add(route.Source, route.Destination, "regional-inbound", route.Bytes, pair.Inbound) {
			return fail()
		}
	}
	v.document, err = json.Marshal(struct {
		Schema     string          `json:"schema"`
		Plan       string          `json:"planSha256"`
		Complete   bool            `json:"completeDeploymentEstimate"`
		Scope      string          `json:"scope"`
		Currency   string          `json:"currency"`
		Forecast   json.RawMessage `json:"forecast"`
		Subtotal   int64           `json:"subtotalMicros"`
		Until      time.Time       `json:"validUntil"`
		Components []component     `json:"components"`
	}{"PlannedComputeTransferCostV1", r.DocumentSHA256, false, "private-vm-interzone-and-directed-regional-transfer-only", "USD", f.JSON(), v.micros, v.validUntil, components})
	if err != nil {
		return fail()
	}
	return v, nil
}

// ObservePlannedComputeTransferCost acquires the complete current public Compute
// catalog under a single fixed deadline. Missing rates refuse even zero traffic.
func (c *ReadClient) ObservePlannedComputeTransferCost(ctx context.Context, p provision.Plan, f provision.ComputeTransferForecast, seconds int64) (PlannedComputeTransferCost, error) {
	fail := func() (PlannedComputeTransferCost, error) {
		return PlannedComputeTransferCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	r, err := p.Review(started)
	if err != nil || !f.ForPlan(p, seconds, started) {
		return fail()
	}
	until := started.Add(c.pricingLifetime())
	if r.ExpiresAt.Before(until) {
		until = r.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	catalog, err := c.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: f.Region(), Service: pricing.ComputeCatalogService})
	if err != nil {
		return PlannedComputeTransferCost{}, err
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(until) {
		return fail()
	}
	if until.Before(catalog.validUntil) {
		catalog.validUntil = until
	}
	return catalog.PricePlannedComputeTransfer(p, f, seconds, finished)
}
