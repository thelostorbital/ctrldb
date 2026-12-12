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

// PlannedMonitoringCost covers explicit byte ingestion and query units only.
// It is not a complete deployment/monitoring estimate or spending authority.
type PlannedMonitoringCost struct {
	planHash               string
	usage                  pricing.MonitoringUsage
	quotes                 []PricingQuote
	micros                 int64
	observedAt, validUntil time.Time
	document               []byte
}

func (v PlannedMonitoringCost) JSON() []byte { return bytes.Clone(v.document) }
func (v PlannedMonitoringCost) FreshFor(plan provision.Plan, usage pricing.MonitoringUsage, at time.Time) bool {
	r, err := plan.Review(at)
	if err != nil || r.Validity != "current" || r.DocumentSHA256 != v.planHash || usage != v.usage || len(v.document) == 0 || len(v.quotes) != 2 || at.Before(v.observedAt) || !at.Before(v.validUntil) {
		return false
	}
	for _, q := range v.quotes {
		if !q.FreshAt(at) {
			return false
		}
	}
	return true
}
func (v PlannedMonitoringCost) Micros(plan provision.Plan, usage pricing.MonitoringUsage, at time.Time) (int64, error) {
	if !v.FreshFor(plan, usage, at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return v.micros, nil
}
func pricePlannedMonitoring(plan provision.Plan, usage pricing.MonitoringUsage, catalog PricingCatalog, at time.Time) (PlannedMonitoringCost, error) {
	fail := func() (PlannedMonitoringCost, error) {
		return PlannedMonitoringCost{}, catalogReadError(ReadFailureInvalid)
	}
	r, err := plan.Review(at)
	if err != nil || r.Validity != "current" {
		return fail()
	}
	profile, err := plannedStorageProfile(plan, "audit", at)
	if err != nil {
		return fail()
	}
	if !catalog.FreshAt(at) || catalog.request != (PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: profile.Location, Service: pricing.MonitoringCatalogService}) {
		return fail()
	}
	v := PlannedMonitoringCost{planHash: r.DocumentSHA256, usage: usage, observedAt: at, validUntil: catalog.validUntil}
	if r.ExpiresAt.Before(v.validUntil) {
		v.validUntil = r.ExpiresAt
	}
	type component struct {
		Product  pricing.MonitoringProduct `json:"product"`
		Quantity json.Number               `json:"baseQuantity"`
		Unit     string                    `json:"baseUnit"`
		Micros   int64                     `json:"amountMicros"`
		Quote    json.RawMessage           `json:"quote"`
	}
	var components []component
	for _, product := range []pricing.MonitoringProduct{pricing.MonitoringMetricVolume, pricing.MonitoringQueryUnits} {
		quantity, unit, err := usage.BaseQuantity(product)
		if err != nil {
			return fail()
		}
		selected, err := catalog.catalog.SelectMonitoring(product, profile.Location, at)
		if err != nil {
			return PlannedMonitoringCost{}, catalogReadError(ReadFailureSchema)
		}
		quote := PricingQuote{quote: selected, catalog: catalog}
		amount, err := quote.ConservativeMicros(quantity, unit, at)
		if err != nil || amount < 0 || v.micros > math.MaxInt64-amount {
			return fail()
		}
		v.micros += amount
		v.quotes = append(v.quotes, quote)
		components = append(components, component{product, quantity, unit, amount, quote.JSON()})
	}
	v.document, err = json.Marshal(struct {
		Schema     string                  `json:"schema"`
		Plan       string                  `json:"planSha256"`
		Complete   bool                    `json:"completeDeploymentEstimate"`
		Scope      string                  `json:"scope"`
		Currency   string                  `json:"currency"`
		Usage      pricing.MonitoringUsage `json:"usage"`
		Subtotal   int64                   `json:"subtotalMicros"`
		Until      time.Time               `json:"validUntil"`
		Components []component             `json:"components"`
	}{"PlannedMonitoringCostV1", v.planHash, false, "monitoring-byte-ingestion-and-query-units-only", "USD", usage, v.micros, v.validUntil, components})
	if err != nil {
		return fail()
	}
	return v, nil
}
func (c *ReadClient) ObservePlannedMonitoringCost(ctx context.Context, plan provision.Plan, usage pricing.MonitoringUsage) (PlannedMonitoringCost, error) {
	fail := func() (PlannedMonitoringCost, error) {
		return PlannedMonitoringCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	if _, _, err := usage.BaseQuantity(pricing.MonitoringMetricVolume); err != nil {
		return fail()
	}
	started := c.clock().UTC()
	r, err := plan.Review(started)
	if err != nil || r.Validity != "current" {
		return fail()
	}
	profile, err := plannedStorageProfile(plan, "audit", started)
	if err != nil {
		return fail()
	}
	until := started.Add(c.pricingLifetime())
	if r.ExpiresAt.Before(until) {
		until = r.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	catalog, err := c.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: profile.Location, Service: pricing.MonitoringCatalogService})
	if err != nil {
		return PlannedMonitoringCost{}, err
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(until) {
		return fail()
	}
	if until.Before(catalog.validUntil) {
		catalog.validUntil = until
	}
	return pricePlannedMonitoring(plan, usage, catalog, finished)
}
